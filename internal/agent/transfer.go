//go:build windows

package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"time"

	"axon/internal/proto"
	"axon/internal/winutil"
)

const fileIOBufSize = 256 << 10

// backupIfExists 覆盖前把已有文件改名成 <name>.bak.<YYYYMMDDHHMMSS>，
// 返回备份路径（原文件不存在时为空）。
// Windows 上 os.Rename 会直接覆盖同名目标，所以先探一遍目标是否存在，
// 重名就加 -1、-2 … 后缀；十个都占满了就报错，由调用方拒收，绝不覆盖原文件。
func backupIfExists(dest string, now time.Time) (string, error) {
	if _, err := os.Stat(dest); err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	base := fmt.Sprintf("%s.bak.%s", dest, now.Format("20060102150405"))
	for i := 0; i < 10; i++ {
		bak := base
		if i > 0 {
			bak = fmt.Sprintf("%s-%d", base, i)
		}
		if _, err := os.Stat(bak); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return "", err
		}
		if err := os.Rename(dest, bak); err != nil {
			return "", err
		}
		return bak, nil
	}
	return "", fmt.Errorf("同名备份已存在 10 个，已拒绝覆盖")
}

// agentSendFile 把本地文件推给控制端。控制端先报已存在的偏移，从那里续传。
// 返回已发送的字节数（成功时等于文件大小）；failMsg 非空表示业务失败（已回状态帧），
// err 仅表示连接层面的错误，调用方遇到 err 应结束会话。
func agentSendFile(c *proto.Conn, st *state, path string) (sent int64, failMsg string, err error) {
	f, oerr := os.Open(path)
	if oerr != nil {
		msg := oerr.Error()
		return 0, msg, c.Send(proto.MsgStatus, proto.PackStatus(false, msg))
	}
	defer f.Close()

	info, serr := f.Stat()
	if serr != nil {
		msg := serr.Error()
		return 0, msg, c.Send(proto.MsgStatus, proto.PackStatus(false, msg))
	}
	if info.IsDir() {
		msg := "是目录，不是文件: " + path
		return 0, msg, c.Send(proto.MsgStatus, proto.PackStatus(false, msg))
	}

	size := uint64(info.Size())
	var sum []byte
	if st.checksum {
		// 复用已打开句柄计算哈希，避免二次打开和 TOCTOU 竞争。
		if s, herr := proto.HashReader(f); herr == nil {
			sum = s
		}
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			msg := serr.Error()
			return 0, msg, c.Send(proto.MsgStatus, proto.PackStatus(false, msg))
		}
	}
	if err := c.Send(proto.MsgFileStart, proto.PackFileStart(path, size, sum)); err != nil {
		return 0, "", err
	}

	// 等控制端告知从哪开始（本地已有 .part 时可续传）
	typ, body, rerr := c.Recv()
	if rerr != nil {
		return 0, "", rerr
	}
	if typ == proto.MsgStatus {
		_, msg, _ := proto.UnpackStatus(body)
		return 0, "对端取消下载: " + msg, nil
	}
	if typ != proto.MsgResumeReq {
		return 0, "", fmt.Errorf("下载握手异常：期望 ResumeReq，收到 0x%02X", typ)
	}
	offset, rerr := proto.UnpackU64(body)
	if rerr != nil {
		return 0, "", rerr
	}
	if offset > size {
		offset = 0
	}
	if offset > 0 {
		if _, err := f.Seek(int64(offset), io.SeekStart); err != nil {
			msg := err.Error()
			return 0, msg, c.Send(proto.MsgStatus, proto.PackStatus(false, msg))
		}
	}

	buf := make([]byte, proto.ChunkSize)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			if err := c.Send(proto.MsgFileChunk, buf[:n]); err != nil {
				return 0, "", err
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			msg := rerr.Error()
			return 0, msg, c.Send(proto.MsgStatus, proto.PackStatus(false, msg))
		}
	}
	return int64(size), "", c.Send(proto.MsgFileEnd, nil)
}

// recvStat 一次上传接收的明细。
type recvStat struct {
	dest    string
	written int64
	resumed uint64
	ok      bool
	msg     string
}

// agentRecvFile 接收控制端上传的文件。先写 <目标>.part，全部到达后校验并改名。
// 中断时 .part 保留，下次同名上传从断点继续。
func agentRecvFile(c *proto.Conn, st *state, startBody []byte) (recvStat, error) {
	var got recvStat

	name, size, sum, err := proto.UnpackFileStart(startBody)
	if err != nil {
		return got, err
	}
	dest := winutil.ResolvePath(st.cwd, name)
	got.dest = dest
	part := dest + ".part"

	var offset uint64
	if fi, statErr := os.Stat(part); statErr == nil {
		offset = uint64(fi.Size())
		if offset > size {
			// 残留的 .part 比源文件还大，无法对齐，丢弃重传
			_ = os.Remove(part)
			offset = 0
		}
	}
	got.resumed, got.written = offset, int64(offset)

	flags := os.O_CREATE | os.O_WRONLY
	if offset == 0 {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(part, flags, 0o644)
	if err != nil {
		got.msg = err.Error()
		return got, c.Send(proto.MsgStatus, proto.PackStatus(false, err.Error()))
	}
	if offset > 0 {
		if _, err := f.Seek(int64(offset), io.SeekStart); err != nil {
			f.Close()
			got.msg = err.Error()
			return got, c.Send(proto.MsgStatus, proto.PackStatus(false, err.Error()))
		}
	}
	if err := c.Send(proto.MsgResumeAck, proto.PackU64(offset)); err != nil {
		f.Close()
		return got, err
	}

	bw := bufio.NewWriterSize(f, fileIOBufSize)
	var hasher hash.Hash
	if len(sum) == sha256.Size && offset == 0 {
		// 非续传时流式计算 SHA-256，省去落盘后的二次全文件读盘。
		hasher = sha256.New()
	}

	written := int64(offset)
	var (
		recvErr      error
		streamBroken bool // 连接或协议已失步，必须终止会话
		peerAborted  bool // 对端显式发 MsgStatus 取消，帧流仍同步
	)
	for {
		typ, body, err := c.Recv()
		if err != nil {
			recvErr = err
			streamBroken = true
			break
		}
		if typ == proto.MsgFileEnd {
			break
		}
		if typ == proto.MsgStatus {
			_, msg, _ := proto.UnpackStatus(body)
			recvErr = errors.New("对端中止: " + msg)
			peerAborted = true
			break
		}
		if typ != proto.MsgFileChunk {
			recvErr = fmt.Errorf("上传中出现意外消息 0x%02X", typ)
			streamBroken = true
			break
		}
		if _, err := bw.Write(body); err != nil {
			recvErr = err
			// 本地写盘失败时对端仍在持续发分块，必须断开以防帧流错位。
			streamBroken = true
			break
		}
		if hasher != nil {
			_, _ = hasher.Write(body)
		}
		written += int64(len(body))
	}

	if ferr := bw.Flush(); ferr != nil && recvErr == nil {
		recvErr = ferr
	}
	if cerr := f.Close(); cerr != nil && recvErr == nil {
		recvErr = cerr
	}
	got.written = written

	if recvErr != nil {
		got.msg = fmt.Sprintf("%v（已保留 %s，下次可从 %d 字节续传）", recvErr, part, written)
		if peerAborted {
			return got, c.Send(proto.MsgStatus, proto.PackStatus(false, got.msg))
		}
		if streamBroken {
			_ = c.Send(proto.MsgStatus, proto.PackStatus(false, got.msg))
			return got, recvErr
		}
		return got, c.Send(proto.MsgStatus, proto.PackStatus(false, got.msg))
	}
	if uint64(written) != size {
		got.msg = fmt.Sprintf("字节数不符: 收到 %d，声明 %d（已保留 %s）", written, size, part)
		return got, c.Send(proto.MsgStatus, proto.PackStatus(false, got.msg))
	}
	if len(sum) == sha256.Size {
		var actual []byte
		var herr error
		if hasher != nil {
			actual = hasher.Sum(nil)
		} else {
			actual, herr = proto.FileSHA256(part)
		}
		if herr != nil || !bytes.Equal(actual, sum) {
			_ = os.Remove(part)
			got.msg = "SHA-256 校验失败，已删除 .part；内容不一致，续传无意义"
			return got, c.Send(proto.MsgStatus, proto.PackStatus(false, got.msg))
		}
	}
	if !st.noBackup {
		bak, berr := backupIfExists(dest, time.Now())
		if berr != nil {
			got.msg = "覆盖前备份失败，已拒收: " + berr.Error()
			return got, c.Send(proto.MsgStatus, proto.PackStatus(false, got.msg))
		}
		if bak != "" {
			got.msg = "原文件已备份为 " + filepath.Base(bak)
		}
	}
	if err := os.Rename(part, dest); err != nil {
		got.msg = err.Error()
		return got, c.Send(proto.MsgStatus, proto.PackStatus(false, got.msg))
	}
	got.ok = true
	if offset > 0 {
		if got.msg != "" {
			got.msg += "；"
		}
		got.msg += fmt.Sprintf("续传自 %d 字节", offset)
	}
	return got, c.Send(proto.MsgStatus, proto.PackStatus(true, successMessage(dest, written, got.msg)))
}

// successMessage 组装上传成功的回执，必须带上备份与续传信息：
// 备份是防覆盖的关键动作，控制端看不到就等于没发生。
func successMessage(dest string, written int64, note string) string {
	msg := fmt.Sprintf("已保存 %s（%d 字节）", dest, written)
	if note != "" {
		msg += "；" + note
	}
	return msg
}
