package domain

import "errors"

type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
)

// Issue 是一条校验结果。Code 是**稳定标识**：后续 API 错误码与 UI 文案按 Code 分支，
// 因此 Code 的取值属于对外契约，只能新增、不能改名或自创同义码。
//
// 当前已冻结的 Code：
//
//	PORT_RANGE | PREFIX_INVALID | PREFIX_TOO_LARGE | MTU_RANGE | KEY_INVALID
//	ENDPOINT_INVALID | SPLIT_EMPTY | MODE_INVALID | KEEPALIVE_RANGE
//
// Message/Hint 是给人看的文案，允许调整；Code 不允许。
type Issue struct {
	Field    string   `json:"field"`
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Hint     string   `json:"hint,omitempty"`
}

func HasErrors(iss []Issue) bool {
	for _, i := range iss {
		if i.Severity == SeverityError {
			return true
		}
	}
	return false
}

func errIssue(field, code, msg, hint string) Issue {
	return Issue{Field: field, Code: code, Severity: SeverityError, Message: msg, Hint: hint}
}

var ErrUnsupportedSpec = errors.New("unsupported spec")
