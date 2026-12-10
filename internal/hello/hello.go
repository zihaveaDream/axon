package hello

import (
	"encoding/json"
	"fmt"
)

// HelloInfo agent 连上后上报的环境画像。
// 控制端拿到这些信息后不必再单独探测权限、系统版本、路径。
type HelloInfo struct {
	Host      string `json:"host"`
	User      string `json:"user"`
	Domain    string `json:"domain"`
	Cwd       string `json:"cwd"`
	OS        string `json:"os"`
	OSBuild   string `json:"os_build"`
	Arch      string `json:"arch"`
	Elevated  bool   `json:"elevated"`
	Integrity string `json:"integrity"`
	PID       int    `json:"pid"`
	LocalTime string `json:"local_time"`
	BootTime  string `json:"boot_time"`
	AgentVer  string `json:"agent_version"`
}

// Marshal 环境画像走 JSON，后续加字段不影响旧对端。
func (h *HelloInfo) Marshal() ([]byte, error) { return json.Marshal(h) }

// Unmarshal 解析对端上报的环境画像。
func Unmarshal(b []byte) (*HelloInfo, error) {
	var h HelloInfo
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// Summary 一行摘要，人类可读模式下打印用。
func (h *HelloInfo) Summary() string {
	role := "标准用户"
	if h.Elevated {
		role = "管理员(已提权)"
	}
	return fmt.Sprintf("%s（%s\\%s，%s）%s %s | %s | %s",
		h.Host, h.Domain, h.User, role, h.OS, h.OSBuild, h.Arch, h.Cwd)
}

// NeedsElevation 供控制端提示：需要读安全日志等操作时是否权限不够。
func (h *HelloInfo) NeedsElevation() bool { return !h.Elevated }
