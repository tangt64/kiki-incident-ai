package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

// Only journalctl's archived journal vacuum is permitted. No rm, volume prune,
// process termination, arbitrary path, or user/LLM command is accepted.
func storageNodeScript(p storagePolicy) string {
	return fmt.Sprintf(`import json,shutil,os,subprocess
path='/var/log/journal' if os.path.isdir('/var/log/journal') else '/'
def usage():
 d=shutil.disk_usage(path)
 return {'total_bytes':d.total,'free_bytes':d.free}
before=usage();after=before;errors=[];state='observed'
percent=before['free_bytes']*100/before['total_bytes']
if percent < %d or before['free_bytes'] < %d*1048576:
 if path != '/var/log/journal':
  errors.append('Persistent journal directory is absent; no cleanup performed')
 else:
  state='completed'
  try:
   r=subprocess.run(['sudo','-n','journalctl','--directory=/var/log/journal','--vacuum-time=%dd','--vacuum-size=%dM'],capture_output=True,text=True,timeout=45)
   if r.returncode: errors.append('journal vacuum failed: '+r.stderr[-600:])
  except Exception as e: errors.append(str(e))
  after=usage()
print(json.dumps({'before':before,'after':after,'state':state,'errors':errors}))
`, p.CleanPercent, p.MinFreeMiB, p.JournalDays, p.JournalMiB)
}
func (s *storageService) cleanNodes(parent context.Context) bool {
	if !s.nodeMu.TryLock() {
		return false
	}
	defer s.nodeMu.Unlock()
	s.mu.Lock()
	p := s.disk.Policy
	s.mu.Unlock()
	if !p.Enabled || !p.JournalEnabled || s.credentials == nil {
		return true
	}
	for _, host := range p.Hosts {
		if parent.Err() != nil {
			break
		}
		ctx, cancel := context.WithTimeout(parent, 60*time.Second)
		address, cred, err := liveDemoTarget(s.store, s.credentials, host)
		r := storageRecord{At: time.Now().UTC(), Host: host, Actor: "오토파일럿 · journal 보관 정책", State: "failed"}
		if err == nil {
			release, e := s.store.AcquireNodeWork(ctx, host, fmt.Sprintf("%s:%d", address, cred.port()), "storage-journal")
			err = e
			if err == nil {
				s.mu.Lock()
				current := s.disk.Policy
				allowed := current.Enabled && current.JournalEnabled
				found := false
				for _, h := range current.Hosts {
					if h == host {
						found = true
					}
				}
				s.mu.Unlock()
				if !allowed || !found {
					release()
					cancel()
					continue
				}
				// Revalidate registration after acquiring the per-node queue.
				latest, latestCred, e := liveDemoTarget(s.store, s.credentials, host)
				if e != nil || latest != address || latestCred != cred {
					release()
					cancel()
					continue
				}
				var finish func(error)
				if s.activities != nil {
					finish = s.activities.begin("autopilot", "ssh", "저장 공간 점검 · 허용된 journal 보관 정리", s.activities.targets([]string{host}))
				}
				payload := storageNodeScript(current)
				var out []byte
				out, err = s.remote(ctx, address, cred, "python3", "-c", "'"+strings.ReplaceAll(payload, "'", "'\"'\"'")+"'")
				if err == nil {
					var result struct {
						Before diskUsage `json:"before"`
						After  diskUsage `json:"after"`
						State  string    `json:"state"`
						Errors []string  `json:"errors"`
					}
					err = json.Unmarshal(out, &result)
					if err == nil && (result.State != "observed" && result.State != "completed" || result.Before.Free > result.Before.Total || result.After.Free > result.After.Total) {
						err = fmt.Errorf("노드 측정 결과 형식 오류")
					}
					if err == nil {
						r.Before = result.Before
						r.After = result.After
						r.State = result.State
						r.Errors = result.Errors
					}
				}
				if finish != nil {
					finishErr := err
					if finishErr == nil && len(r.Errors) > 0 {
						finishErr = fmt.Errorf("%s", strings.Join(r.Errors, " / "))
					}
					finish(finishErr)
				}
				release()
			}
		}
		cancel()
		if err != nil {
			r.Errors = append(r.Errors, "SSH 점검·정리 실패: "+err.Error())
		}
		if r.Before.Total == 0 || r.After.Total == 0 {
			r.Errors = append(r.Errors, "노드 저장 공간 측정 결과 없음")
		}
		if len(r.Errors) > 0 {
			r.State = "failed"
		}
		if r.After.Free > r.Before.Free {
			r.Freed = int64(r.After.Free - r.Before.Free)
		}
		r.Message = fmt.Sprintf("%s 저장 공간 점검 · %s · 실제 여유 공간 증가 %d바이트", host, r.State, r.Freed)
		if r.State == "completed" && storageLevel(r.After, p) != "normal" {
			r.Message += " · 공간 부족 지속: 원인 확인 필요"
		}
		// Normal checks do not flood the history; only cleanup, warnings and failures.
		if r.State == "observed" && storageLevel(r.After, p) == "normal" {
			s.mu.Lock()
			wasAbnormal := false
			for _, old := range s.disk.History {
				if old.Host == host {
					wasAbnormal = old.State == "failed" || storageLevel(old.After, p) != "normal"
					break
				}
			}
			s.mu.Unlock()
			if !wasAbnormal {
				continue
			}
			r.State = "recovered"
			r.Message = host + " 저장 공간 정상 회복 확인 · 서비스 복구 여부는 별도 검증"
		}
		s.mu.Lock()
		duplicate := false
		for _, old := range s.disk.History {
			if old.Host == host {
				duplicate = old.State == r.State && old.Message == r.Message && fmt.Sprint(old.Errors) == fmt.Sprint(r.Errors) && r.Freed == 0 && r.At.Sub(old.At) < time.Hour
				break
			}
		}
		if !duplicate {
			if e := s.recordLocked(r); e != nil {
				err = e
			}
		}
		s.mu.Unlock()
		if err != nil {
			log.Printf("storage node %s: %v", host, err)
		}
	}
	return true
}
