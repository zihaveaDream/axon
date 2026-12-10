package controller

import "testing"

// supportsCtrlHello 决定要不要给对端发控制端身份帧。
// 判错的代价很实在：给旧 agent 发未知帧会直接把它踢下线，所以边界要钉住。
func TestSupportsCtrlHello(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"0.2.0", true},
		{"v0.2.0", true},
		{"0.2.1", true},
		{"0.3.0", true},
		{"0.4.0", true},
		{"0.1.3", false}, // 上一个版本，不认识 0x51
		{"0.10.0", true}, // 字符串比较会把它判成 1，必须按数字比
		{"1.2.0", false}, // 旧扁平目录线的版本号，不支持
		{"1.0.0", false},
		{"", false}, // 旧版 agent 的 hello 没有版本字段
		{"?", false},
		{"garbage", false},
	}
	for _, c := range cases {
		if got := supportsCtrlHello(c.ver); got != c.want {
			t.Fatalf("supportsCtrlHello(%q) = %v，期望 %v", c.ver, got, c.want)
		}
	}
}

func TestBuildGrepCmdRejectsInjection(t *testing.T) {
	got, err := buildGrepCmd("ERROR", `C:\logs\app.log`)
	if err != nil {
		t.Fatalf("合法参数不应报错: %v", err)
	}
	want := `findstr /N /R /C:"ERROR" "C:\logs\app.log"`
	if got != want {
		t.Fatalf("buildGrepCmd = %q, want %q", got, want)
	}

	badCases := [][2]string{
		{"ERROR", `C:\a.txt" & calc`},
		{"ERROR", `C:\a.txt | whoami`},
		{"ERROR & whoami", `C:\a.txt`},
		{"ERROR", "C:\\a.txt\ndel x"},
	}
	for _, tc := range badCases {
		if cmd, err := buildGrepCmd(tc[0], tc[1]); err == nil {
			t.Fatalf("注入参数 (%q, %q) 应被拒绝，实际返回 %q", tc[0], tc[1], cmd)
		}
	}
}

func TestSplitArgs(t *testing.T) {
	got := splitArgs(`"C:\Program Files\a.txt" "D:\out dir\b.txt"`)
	if len(got) != 2 || got[0] != `C:\Program Files\a.txt` || got[1] != `D:\out dir\b.txt` {
		t.Fatalf("splitArgs 结果不对: %#v", got)
	}
}
