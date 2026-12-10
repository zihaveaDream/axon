package hello

import (
	"encoding/json"
	"os"
	"runtime"
	"time"
)

// CtrlInfo 控制端身份，由控制端建立会话后主动上报（proto.MsgCtrlHello）。
// 方向与 HelloInfo 相反：HelloInfo 是 agent → 控制端，这里是控制端 → agent，
// 目的只有一个——让被控端打印「谁在操作」。
//
// 旧版 agent 不识别这个帧（会走 default 分支断连），所以控制端必须按
// 对端上报的 AgentVer 门控发送，见 controller.supportsCtrlHello。
type CtrlInfo struct {
	Operator  string `json:"operator"`
	Host      string `json:"host"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Ver       string `json:"ver"`
	PID       int    `json:"pid"`
	LocalTime string `json:"local_time"`
}

// Marshal 身份信息走 JSON，后续加字段不影响旧 agent。
func (c *CtrlInfo) Marshal() ([]byte, error) { return json.Marshal(c) }

// UnmarshalCtrl 解析控制端上报的身份。
func UnmarshalCtrl(b []byte) (*CtrlInfo, error) {
	var c CtrlInfo
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// LocalCtrl 用本机信息填充控制端身份。operator 为空时取默认「用户@主机」，
// 便于被控端一眼看出是哪台机器、哪个账号在操作。
func LocalCtrl(operator, ver string) *CtrlInfo {
	host, err := os.Hostname()
	if err != nil {
		host = ""
	}
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("USERNAME")
	}
	if user == "" {
		user = "unknown"
	}
	if operator == "" {
		if host != "" {
			operator = user + "@" + host
		} else {
			operator = user
		}
	}
	return &CtrlInfo{
		Operator:  operator,
		Host:      host,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Ver:       ver,
		PID:       os.Getpid(),
		LocalTime: time.Now().Format("2006-01-02 15:04:05"),
	}
}
