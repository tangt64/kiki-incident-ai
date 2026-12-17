package core

import (
	"regexp"
	"strings"
)

// 사용자 관리자 아래의 유닛은 시스템 서비스와 권한 및 실행 범위가 다르다.
// 메시지에서 읽은 이름은 상관 분석과 표시에만 쓰고 실행 대상으로 쓰지 않는다.
var userManager = regexp.MustCompile(`^user@[0-9]+\.service$`)
var childFailure = regexp.MustCompile(`(?i)(?:^|\s)([a-z0-9_@.:-]{1,240}\.(?:service|scope|socket|timer|mount)):\s+(?:failed with result|main process exited|entered failed|failed to start|start request repeated|control process exited)`)

func ChildFailure(parent, message string) string {
	if !userManager.MatchString(parent) {
		return ""
	}
	m := childFailure.FindStringSubmatch(message)
	if len(m) != 2 || strings.EqualFold(m[1], parent) {
		return ""
	}
	return m[1]
}
func UserChild(i Incident) string {
	if !userManager.MatchString(i.Unit) {
		return ""
	}
	if _, v, ok := strings.Cut(i.Key, "|user-unit|"); ok {
		return v
	}
	for _, e := range i.Evidence {
		if child := ChildFailure(i.Unit, e.Message); child != "" {
			return child
		}
	}
	return ""
}
