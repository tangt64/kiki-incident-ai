package core

import "testing"

func TestServiceRecoveryApprovalHistoryFiltersBoundsAndRedactsDetachedCopies(t *testing.T) {
	s := &Store{}
	for i := 0; i < 125; i++ {
		s.state.ServiceRecoveryGrants = append(s.state.ServiceRecoveryGrants, ServiceRecoveryGrant{ID: "grant", ProfileID: "nfs", UID: i, CredentialBinding: "private-binding"})
	}
	s.state.ServiceRecoveryGrants = append(s.state.ServiceRecoveryGrants, ServiceRecoveryGrant{ProfileID: "other", CredentialBinding: "other-secret"})
	for _, limit := range []int{0, 1, 100, 101} {
		rows := s.ServiceRecoveryApprovals("nfs", limit)
		want := limit
		if limit < 1 || limit > 100 {
			want = 20
		}
		if len(rows) != want || rows[0].UID != 124 {
			t.Fatal(len(rows), rows)
		}
		for _, g := range rows {
			if g.ProfileID != "nfs" || g.CredentialBinding != "" {
				t.Fatal(g)
			}
		}
		rows[0].ApprovedBy = "edited"
		if s.state.ServiceRecoveryGrants[124].ApprovedBy != "" || s.state.ServiceRecoveryGrants[124].CredentialBinding != "private-binding" {
			t.Fatal("audit read mutated authorization")
		}
	}
	if len(s.ServiceRecoveryApprovals("absent", 100)) != 0 {
		t.Fatal("cross-profile history")
	}
}
