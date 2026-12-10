//go:build windows

package winutil

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	advapi32                       = syscall.NewLazyDLL("advapi32.dll")
	ntdll                          = syscall.NewLazyDLL("ntdll.dll")
	procMultiByteToWideChar        = kernel32.NewProc("MultiByteToWideChar")
	procGetConsoleOutputCP         = kernel32.NewProc("GetConsoleOutputCP")
	procSetConsoleOutputCP         = kernel32.NewProc("SetConsoleOutputCP")
	procGetConsoleMode             = kernel32.NewProc("GetConsoleMode")
	procGetTickCount64             = kernel32.NewProc("GetTickCount64")
	procCreateJobObjectW           = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject    = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject   = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject         = kernel32.NewProc("TerminateJobObject")
	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procGetTokenInformation        = advapi32.NewProc("GetTokenInformation")
	procRtlGetVersion              = ntdll.NewProc("RtlGetVersion")
)

const (
	// TokenElevation 信息类编号（winnt.h TOKEN_INFORMATION_CLASS）
	tokenElevationClass = 20

	// Windows Job Object 常量
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000
	processSetQuota                   = 0x0100
	processTerminate                  = 0x0001

	// MultiByteToWideChar 代码页常量
	cpACP   = 0
	cpOEMCP = 1
)

// EnableUTF8Console 把当前控制台输出代码页切成 UTF-8，避免中文显示成乱码。
// 返回原代码页，供退出时恢复；0 表示没有控制台或本来就是 UTF-8。
func EnableUTF8Console() uint32 {
	orig, _, _ := procGetConsoleOutputCP.Call()
	if orig == 0 || orig == 65001 {
		return 0
	}
	procSetConsoleOutputCP.Call(65001)
	return uint32(orig)
}

func RestoreConsoleCP(cp uint32) {
	if cp != 0 {
		procSetConsoleOutputCP.Call(uintptr(cp))
	}
}

// IsTerminal 判断句柄是否为真实控制台。进度条只在控制台里画，
// 重定向到文件或管道时不输出 \r 刷屏。
func IsTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	return r != 0
}

// DecodeToUTF8 把命令输出转成 UTF-8。
// 支持 UTF-16LE/BE BOM、UTF-8 原样直通、以及中文 Windows 的 OEM/ANSI（CP936/GBK）代码页转换。
func DecodeToUTF8(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	// 处理 UTF-16LE / UTF-16BE BOM（部分 Windows 工具如 wmic / powershell 重定向可能输出 UTF-16）
	if len(b) >= 2 && len(b)%2 == 0 {
		if b[0] == 0xFF && b[1] == 0xFE {
			return decodeUTF16(b[2:], true)
		}
		if b[0] == 0xFE && b[1] == 0xFF {
			return decodeUTF16(b[2:], false)
		}
	}
	if utf8.Valid(b) {
		return b
	}
	// 优先按当前系统 OEM 代码页（cmd.exe / 控制台原生工具输出），失败再回退 ANSI 代码页。
	if out, ok := multiByteToUTF8(cpOEMCP, b); ok {
		return out
	}
	if out, ok := multiByteToUTF8(cpACP, b); ok {
		return out
	}
	return b
}

func decodeUTF16(b []byte, littleEndian bool) []byte {
	u := make([]uint16, len(b)/2)
	for i := range u {
		if littleEndian {
			u[i] = binary.LittleEndian.Uint16(b[i*2:])
		} else {
			u[i] = binary.BigEndian.Uint16(b[i*2:])
		}
	}
	return []byte(string(utf16.Decode(u)))
}

func multiByteToUTF8(codePage uintptr, b []byte) ([]byte, bool) {
	n, _, _ := procMultiByteToWideChar.Call(
		codePage, 0,
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)),
		0, 0)
	if n == 0 {
		return nil, false
	}
	wide := make([]uint16, n)
	r, _, _ := procMultiByteToWideChar.Call(
		codePage, 0,
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)),
		uintptr(unsafe.Pointer(&wide[0])), uintptr(n))
	if r == 0 {
		return nil, false
	}
	return []byte(string(utf16.Decode(wide[:r]))), true
}

// EscapeArg 按 Windows CommandLineToArgvW 规则转义单个命令行参数，
// 正确处理双引号以及双引号前和末尾连续反斜杠的翻倍规则。
func EscapeArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\n\v\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			slashes++
		case '"':
			for j := 0; j < slashes*2+1; j++ {
				b.WriteByte('\\')
			}
			b.WriteByte('"')
			slashes = 0
		default:
			for j := 0; j < slashes; j++ {
				b.WriteByte('\\')
			}
			slashes = 0
			b.WriteByte(c)
		}
	}
	for j := 0; j < slashes*2; j++ {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

// ProcessJob 封装 Windows Job Object，用于在命令超时或取消时递归终止整个子进程树。
type ProcessJob struct {
	handle syscall.Handle
}

// NewKillOnCloseJob 创建一个启用 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 的匿名 Job Object。
func NewKillOnCloseJob() (*ProcessJob, error) {
	h, _, err := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("CreateJobObjectW 失败: %w", err)
	}
	// 按平台精确构造 JOBOBJECT_EXTENDED_LIMIT_INFORMATION：
	// amd64 为 144 字节，386 为 112 字节；两者 LimitFlags 均位于偏移 16。
	size := 112
	if unsafe.Sizeof(uintptr(0)) == 8 {
		size = 144
	}
	buf := make([]byte, size)
	binary.LittleEndian.PutUint32(buf[16:20], jobObjectLimitKillOnJobClose)

	r, _, serr := procSetInformationJobObject.Call(
		h,
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if r == 0 {
		_ = syscall.CloseHandle(syscall.Handle(h))
		return nil, fmt.Errorf("SetInformationJobObject 失败: %w", serr)
	}
	return &ProcessJob{handle: syscall.Handle(h)}, nil
}

// AssignPID 将指定进程及其后续派生子进程加入 Job。
func (j *ProcessJob) AssignPID(pid int) error {
	if j == nil || j.handle == 0 || pid <= 0 {
		return nil
	}
	ph, _, err := procOpenProcess.Call(processSetQuota|processTerminate, 0, uintptr(pid))
	if ph == 0 {
		return fmt.Errorf("OpenProcess(%d) 失败: %w", pid, err)
	}
	defer syscall.CloseHandle(syscall.Handle(ph))

	r, _, aerr := procAssignProcessToJobObject.Call(uintptr(j.handle), ph)
	if r == 0 {
		return fmt.Errorf("AssignProcessToJobObject(%d) 失败: %w", pid, aerr)
	}
	return nil
}

// Terminate 立即终止 Job 内的全部进程。
func (j *ProcessJob) Terminate(exitCode uint32) {
	if j == nil || j.handle == 0 {
		return
	}
	procTerminateJobObject.Call(uintptr(j.handle), uintptr(exitCode))
}

// Close 关闭 Job 句柄（同时触发 KILL_ON_JOB_CLOSE 清理所有残留孙进程）。
func (j *ProcessJob) Close() {
	if j == nil || j.handle == 0 {
		return
	}
	_ = syscall.CloseHandle(j.handle)
	j.handle = 0
}

// osVersionInfoExW 对应 RtlGetVersion 需要的 OSVERSIONINFOEXW。
type osVersionInfoExW struct {
	OSVersionInfoSize uint32
	MajorVersion      uint32
	MinorVersion      uint32
	BuildNumber       uint32
	PlatformID        uint32
	CSDVersion        [128]uint16
	ServicePackMajor  uint16
	ServicePackMinor  uint16
	SuiteMask         uint16
	ProductType       byte
	Reserved          byte
}

func getOSVersion() osVersionInfoExW {
	info := osVersionInfoExW{}
	info.OSVersionInfoSize = uint32(unsafe.Sizeof(info))
	procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info)))
	return info
}

// OSInfo 一次系统调用同时返回人类可读的系统名与主.次.构建号。
func OSInfo() (name, build string) {
	v := getOSVersion()
	build = fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	switch {
	case v.MajorVersion == 6 && v.MinorVersion == 1:
		name = "Windows 7/2008R2"
	case v.MajorVersion == 6 && v.MinorVersion == 2:
		name = "Windows 8/2012"
	case v.MajorVersion == 6 && v.MinorVersion == 3:
		name = "Windows 8.1/2012R2"
	case v.MajorVersion == 10 && v.BuildNumber >= 22000:
		name = "Windows 11/Server2022+"
	case v.MajorVersion == 10:
		name = "Windows 10/Server2016+"
	default:
		name = fmt.Sprintf("Windows %d.%d", v.MajorVersion, v.MinorVersion)
	}
	return name, build
}

// OSName 返回人类可读的系统名称，用于区分 Win7 / 2012 这类老系统。
func OSName() string {
	name, _ := OSInfo()
	return name
}

// OSBuild 返回主.次.构建号。
func OSBuild() string {
	_, build := OSInfo()
	return build
}

// IsElevated 判断当前进程是否已提升到管理员完整性级别。
func IsElevated() bool {
	proc, perr := syscall.GetCurrentProcess()
	if perr != nil {
		return false
	}
	var token syscall.Token
	if err := syscall.OpenProcessToken(proc, syscall.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()

	var elev struct{ TokenIsElevated uint32 }
	var retLen uint32
	r, _, _ := procGetTokenInformation.Call(
		uintptr(token),
		uintptr(tokenElevationClass),
		uintptr(unsafe.Pointer(&elev)),
		uintptr(unsafe.Sizeof(elev)),
		uintptr(unsafe.Pointer(&retLen)))
	if r == 0 {
		return false
	}
	return elev.TokenIsElevated != 0
}

// BootTime 用开机时长反推开机时间，无需额外 API。
// 兼容 32 位（386）下 GetTickCount64 通过 r1(低 32 位) + r2(高 32 位) 返回 64 位毫秒数。
func BootTime() string {
	r1, r2, _ := procGetTickCount64.Call()
	var ms uint64
	if unsafe.Sizeof(uintptr(0)) == 4 {
		ms = uint64(uint32(r1)) | (uint64(uint32(r2)) << 32)
	} else {
		ms = uint64(r1)
	}
	if ms == 0 {
		return ""
	}
	up := time.Duration(ms) * time.Millisecond
	return time.Now().Add(-up).Format("2006-01-02 15:04:05")
}

// ResolvePath 以 base 为基准解析 p；base 为空时用进程当前目录。
func ResolvePath(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	if base == "" {
		if abs, err := filepath.Abs(p); err == nil {
			return abs
		}
		return p
	}
	return filepath.Clean(filepath.Join(base, p))
}

// InitialCwd 返回进程启动目录；失败时返回空串（表示继承）。
func InitialCwd() string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	return wd
}

// Comspec 返回 cmd.exe 的完整路径。
func Comspec() string {
	if v := os.Getenv("COMSPEC"); v != "" {
		return v
	}
	if v := os.Getenv("SystemRoot"); v != "" {
		return filepath.Join(v, "System32", "cmd.exe")
	}
	return `C:\Windows\System32\cmd.exe`
}
