package main

import "strings"

// simpleConversationReply handles only unambiguous, standalone phrases.
// Questions with a selected operational target always use the evidence path.
func simpleConversationReply(question, host, incidentID string) (string, bool) {
	if host != "" || incidentID != "" {
		return "", false
	}
	q := strings.ToLower(strings.TrimSpace(question))
	q = strings.TrimSpace(strings.TrimRight(q, "!?！？，,。.~～ "))
	switch q {
	case "안녕", "안녕하세요", "안녕하십니까", "반가워요", "반갑습니다", "hi", "hello", "hey":
		return "안녕하세요! 무엇을 도와드릴까요? 노드 상태나 장애가 궁금하면 편하게 물어보세요.", true
	case "고마워", "고마워요", "감사합니다", "감사해요", "thank you", "thanks":
		return "도움이 되었다니 다행입니다. 다른 노드나 장애도 확인해 드릴게요.", true
	case "잘 지내", "잘 지내요", "어떻게 지내", "어떻게 지내요":
		return "저는 준비되어 있어요. 확인하고 싶은 노드나 장애가 있으면 말씀해 주세요.", true
	case "넌 누구야", "누구세요", "너는 누구야", "뭐 하는 서비스야", "어떤 서비스야":
		return "저는 KIKI Incident AI입니다. 등록된 노드와 장애 기록을 바탕으로 상태를 설명하고 점검·복구 절차를 안내합니다. 실제 조치는 승인 절차를 거칩니다.", true
	case "도움말", "사용법", "어떻게 사용해", "어떻게 사용하나요", "뭘 할 수 있어", "뭐 할 수 있어", "무엇을 할 수 있나요":
		return "예를 들어 ‘node-1 상태 알려줘’, ‘미해결 장애 요약해줘’, ‘이 장애의 근거는?’처럼 물어보세요. 특정 장애는 화면에서 선택하면 더 정확히 답할 수 있습니다. 실제 명령 실행에는 별도 승인이 필요합니다.", true
	}
	return "", false
}
