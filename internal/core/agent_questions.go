package core

// Preserve a separate bounded conversation window when monitoring is noisy.
// The combined file remains bounded to 300 messages; no schema migration is needed.
func retainAgentMessages(messages []AgentMessage) []AgentMessage {
	questions, operations := 0, 0
	kept := make([]AgentMessage, 0, len(messages))
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role == "user" || m.Role == "assistant" {
			if questions >= 100 {
				continue
			}
			questions++
		} else {
			if operations >= 200 {
				continue
			}
			operations++
		}
		kept = append(kept, m)
	}
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}
	return kept
}

func (s *Store) RecentQuestionMessages(limit int, hosts ...string) []AgentMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 || limit > 100 {
		limit = 100
	}
	messages := make([]AgentMessage, 0, 100)
	for _, m := range s.state.AgentMessages {
		if m.Role != "user" && m.Role != "assistant" {
			continue
		}
		if len(hosts) > 0 && hosts[0] != "" && m.Host != hosts[0] {
			continue
		}
		messages = append(messages, m)
	}
	if len(messages) > limit {
		messages = messages[len(messages)-limit:]
	}
	return messages
}
