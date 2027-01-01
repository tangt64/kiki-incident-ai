package core

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	RCUHistory     = "커널 RCU 지연 추적"
	ClockHistory   = "가상 시계·타이머 지연"
	ReleaseHistory = "세션 반환 권한 거부"
	PipeHistory    = "웹 점검 타이머 출력 중단"
)

// 대조할 CPU·저널 시각·인스턴스 식별자만 전달한다.
type HostHistory struct {
	ResumeAt                  int64                 `json:",omitempty"`
	Follow                    *FollowProbe          `json:",omitempty"`
	AppIDs                    []string              `json:",omitempty"`
	SessionApp, ValidationPod string                `json:",omitempty"`
	Groups                    map[string][]Evidence `json:"-"`
	Stopped                   []string              `json:",omitempty"`
	Migrations                []string              `json:",omitempty"`
	Services                  []string              `json:",omitempty"`
	Scoped                    bool                  `json:",omitempty"`
	User, Source, Minute      string
	Exits                     map[string]int64
	CPU                       int
	Release                   []int64
	Pipe                      []int64
}

var stallLine = regexp.MustCompile("^rcu: +([0-9]{1,3})-[.]{3}!: [(][0-9]+ GPs behind[)] idle=[a-f0-9x/]+ softirq=[0-9]+/[0-9]+ fqs=[0-9]+$")
var traceHeader = []*regexp.Regexp{
	regexp.MustCompile("^Hardware name: [a-zA-Z0-9., /_-]+, BIOS [a-zA-Z0-9. /_-]+$"),
	regexp.MustCompile("^RIP: [0-9a-f]+:default_idle[+]0x[a-f0-9]+/0x[a-f0-9]+$"),
	regexp.MustCompile("^Code: ([a-f0-9]{2} )+<[a-f0-9]{2}>( [a-f0-9]{2})+$"),
	regexp.MustCompile("^RSP: [a-f0-9]+:[a-f0-9]+ EFLAGS: [a-f0-9]+$"),
	regexp.MustCompile("^RAX: [a-f0-9]+ RBX: [a-f0-9]+ RCX: [a-f0-9]+$"),
	regexp.MustCompile("^RDX: [a-f0-9]+ RSI: [a-f0-9]+ RDI: [a-f0-9]+$"),
	regexp.MustCompile("^RBP: [a-f0-9]+ R08: [a-f0-9]+ R09: [a-f0-9]+$"),
	regexp.MustCompile("^R10: [a-f0-9]+ R11: [a-f0-9]+ R12: [a-f0-9]+$"),
	regexp.MustCompile("^R13: [a-f0-9]+ R14: [a-f0-9]+ R15: [a-f0-9]+$"),
	regexp.MustCompile("^FS: [a-f0-9]+[(][a-f0-9]+[)] GS:[a-f0-9]+[(][a-f0-9]+[)] knlGS:[a-f0-9]+$"),
	regexp.MustCompile("^CS: [a-f0-9]+ DS: [a-f0-9]+ ES: [a-f0-9]+ CR0: [a-f0-9]+$"),
	regexp.MustCompile("^CR2: [a-f0-9]+ CR3: [a-f0-9]+ CR4: [a-f0-9]+$"),
}
var frame = regexp.MustCompile("^([?] )?([a-zA-Z0-9_]+)[+]0x[a-f0-9]+/0x[a-f0-9]+$")
var irqStack = strings.Fields("rcu_dump_cpu_stacks print_other_cpu_stall check_cpu_stall rcu_pending rcu_sched_clock_irq update_process_times __pfx_tick_nohz_highres_handler tick_sched_handle __pfx_tick_nohz_highres_handler tick_nohz_highres_handler __hrtimer_run_queues hrtimer_interrupt sched_clock __sysvec_apic_timer_interrupt sysvec_apic_timer_interrupt")
var idleStack = strings.Fields("asm_sysvec_apic_timer_interrupt __pfx_default_idle default_idle default_idle_call cpuidle_idle_call do_idle cpu_startup_entry start_secondary secondary_startup_64_no_verify")
var watchdog = []*regexp.Regexp{
	regexp.MustCompile("^clocksource: timekeeping watchdog on CPU[0-9]+: Marking clocksource 'tsc' as unstable because the skew is too large:$"),
	regexp.MustCompile("^clocksource: 'kvm-clock' wd_nsec: [0-9]+ wd_now: [0-9a-f]+ wd_last: [0-9a-f]+ mask: [0-9a-f]+$"),
	regexp.MustCompile("^clocksource: 'tsc' cs_nsec: [0-9]+ cs_now: [0-9a-f]+ cs_last: [0-9a-f]+ mask: [0-9a-f]+$"),
	regexp.MustCompile("^clocksource: 'kvm-clock' [(]not 'tsc'[)] is current clocksource[.]$"),
}
var timerDelay = regexp.MustCompile("^hrtimer: interrupt took [1-9][0-9]{0,5} ns$")

func line(e Evidence) string { return strings.Join(strings.Fields(e.Message), " ") }
func kernelBlock(es []Evidence, size, errors int) bool {
	if len(es) < size || es[size-1].Time.Sub(es[0].Time) > time.Second {
		return false
	}
	for j, e := range es[:size] {
		if e.Process != "" || j < errors && e.Severity != "error" || j >= errors && e.Severity != "warning" {
			return false
		}
	}
	return true
}

// 빈 유닛의 임의 커널 오류를 묶지 않는다. 인터럽트와 idle 스택 양쪽이 완결돼야 한다.
func idleTrace(es []Evidence, cpu string) int {
	size := 3 + len(traceHeader) + 5 + len(irqStack) + len(idleStack)
	if !kernelBlock(es, size, 2) {
		return 0
	}
	if ok, _ := regexp.MatchString("^rcu: [(]detected by "+cpu+", t=[0-9]+ jiffies, g=[0-9]+, q=[0-9]+ ncpus=[0-9]+[)]$", line(es[1])); !ok {
		return 0
	}
	if ok, _ := regexp.MatchString("^CPU: "+cpu+" PID: 0 Comm: swapper/"+cpu+" Tainted: G L -+ -+ [0-9a-z._-]+ #[0-9]+$", line(es[2])); !ok {
		return 0
	}
	for k, p := range traceHeader {
		if !p.MatchString(line(es[k+3])) {
			return 0
		}
	}
	j := 3 + len(traceHeader)
	if line(es[j]) != "Call Trace:" {
		return 0
	}
	j++
	for k, stack := range [][]string{irqStack, idleStack} {
		tag := []string{"IRQ", "TASK"}[k]
		if line(es[j]) != "<"+tag+">" {
			return 0
		}
		j++
		for _, name := range stack {
			m := frame.FindStringSubmatch(line(es[j]))
			if m == nil || m[2] != name {
				return 0
			}
			j++
		}
		if line(es[j]) != "</"+tag+">" {
			return 0
		}
		j++
	}
	return j
}

func hostCandidate(i Incident) bool {
	return i.Environment == "" && i.Unit == "" && strings.HasPrefix(i.Key, i.Host+"|ssh-journal:") && strings.Count(i.Key, "|") == 1 && len(i.Evidence)+i.ArchivedEvidenceCount <= 2400
}
func hostBreakdown(i Incident, es []Evidence) ([]CauseReview, *HostHistory) {
	if !hostCandidate(i) || len(es) == 0 {
		return nil, nil
	}
	sort.SliceStable(es, func(a, b int) bool { return es[a].Time.Before(es[b].Time) })
	if !es[len(es)-1].Time.Equal(i.LastSeen) {
		return nil, nil
	}
	ids := map[string]bool{}
	for _, e := range es {
		if e.EventID == "" || ids[e.EventID] || e.Time.IsZero() || e.SessionUnit != "" || e.Container != "" || strings.ContainsAny(strings.TrimSpace(e.Message), "\r\n") || i.Key != i.Host+"|"+e.Source {
			return nil, nil
		}
		ids[e.EventID] = true
	}
	h := &HostHistory{CPU: -1}
	parts := map[string]CauseReview{}
	for len(es) > 0 {
		e := es[0]
		msg := line(e)
		kind, size := "", 1
		switch {
		case scopedMount(e):
			kind = CgroupMountCause
		case stallLine.MatchString(msg):
			cpu := stallLine.FindStringSubmatch(msg)[1]
			if h.CPU != -1 {
				return nil, nil
			}
			fmt.Sscan(cpu, &h.CPU)
			kind, size = RCUHistory, idleTrace(es, cpu)
			if size == 0 {
				return nil, nil
			}
		case watchdog[0].MatchString(msg):
			kind, size = ClockHistory, len(watchdog)
			if !kernelBlock(es, size, 0) {
				return nil, nil
			}
			for j, re := range watchdog {
				if !re.MatchString(line(es[j])) {
					return nil, nil
				}
			}
		case timerDelay.MatchString(msg) && kernelBlock(es, 1, 0):
			kind = ClockHistory
		case strings.TrimSpace(e.Message) == "pam_systemd(login:session): Failed to release session: Access denied" && e.Severity == "error" && e.Process == "" && len(h.Release) < 3:
			kind = ReleaseHistory
			h.Release = append(h.Release, e.Time.UnixMicro())
		case strings.TrimSpace(e.Message) == "Failed to print table: Broken pipe" && e.Severity == "error" && (e.Process == "systemctl" || e.Process == "") && len(h.Pipe) < 6:
			kind = PipeHistory
			h.Pipe = append(h.Pipe, e.Time.UnixMicro())
		default:
			return nil, nil
		}
		b := parts[kind]
		b.Kind = kind
		b.Count += size
		b.Last = es[size-1].Time
		b.Note = "원인별 운영 상태 및 재발 검증 필요"
		parts[kind] = b
		es = es[size:]
	}
	if len(parts) == 1 && parts[CgroupMountCause].Count > 0 {
		return nil, nil
	}
	out := []CauseReview{}
	for _, r := range parts {
		out = append(out, r)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Kind < out[b].Kind })
	return out, h
}

// 저장 직전에 보관 근거까지 다시 분류해 결과가 전 범위를 정확히 덮는지 확인한다.
func (s *Store) completeHostReview(i Incident, rows []CauseReview, start time.Time) bool {
	if !hostCandidate(i) || len(rows) == 0 || i.LastSeen.IsZero() || start.Sub(i.LastSeen) < 15*time.Minute {
		return false
	}
	for _, r := range rows {
		if !r.Verified || r.Kind == CgroupMountCause && len(rows) == 1 {
			return false
		}
		if (r.Kind == RCUHistory || r.Kind == ClockHistory) && start.Sub(r.Last) < 24*time.Hour {
			return false
		}
	}
	parts, h, err := s.ReviewEvidence(i)
	if err != nil || h == nil || len(rows) != len(parts) {
		return false
	}
	for j, v := range parts {
		r := rows[j]
		if v.Kind != r.Kind || v.Count != r.Count || !v.Last.Equal(r.Last) {
			return false
		}
	}
	return true
}
