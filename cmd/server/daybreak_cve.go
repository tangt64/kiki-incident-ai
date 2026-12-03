package main

type daybreakCVE struct {
	CVE              string `json:"cve"`
	Package          string `json:"package"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version"`
	FixAvailable     bool   `json:"fix_available"`
	Severity         string `json:"severity"`
	Title            string `json:"title"`
	Source           string `json:"source"`
	Status           string `json:"status"`
}
type daybreakDBUpdate struct {
	Repository    string `json:"repository"`
	State         string `json:"state"`
	FinishedAt    string `json:"finished_at"`
	ReloadPending bool   `json:"reload_pending"`
}

type daybreakCVEScan struct {
	DBUpdate        *daybreakDBUpdate `json:"db_update,omitempty"`
	State           string            `json:"state"`
	Reason          string            `json:"reason"`
	Scanner         string            `json:"scanner"`
	ScannerVersion  string            `json:"scanner_version"`
	DBUpdatedAt     string            `json:"db_updated_at"`
	OSFamily        string            `json:"os_family"`
	OSVersion       string            `json:"os_version"`
	PackageCount    int               `json:"package_count"`
	Total           int               `json:"total"`
	BySeverity      map[string]int    `json:"by_severity"`
	Truncated       bool              `json:"truncated"`
	Vulnerabilities []daybreakCVE     `json:"vulnerabilities"`
}
