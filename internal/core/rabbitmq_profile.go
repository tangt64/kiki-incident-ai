package core

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var rabbitMQNode = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}@[A-Za-z0-9][A-Za-z0-9_.-]{0,189}$`)
var rabbitMQVersion = regexp.MustCompile(`^4\.2\.[0-9]+$`)
var rabbitMQScope = regexp.MustCompile(`^broker-[a-f0-9]{64}$`)

type RabbitMQObservation struct {
	StreamID        string   `json:"stream_id"`
	TargetNode      string   `json:"target_node"`
	Members         []string `json:"members"`
	Running         []string `json:"running"`
	Writer          string   `json:"writer"`
	Epoch           int64    `json:"epoch"`
	CommittedOffset int64    `json:"committed_offset"`
	RecoveryReady   bool     `json:"recovery_ready"`
}

// One explicit queue/vhost and one approved missing member. No discovery,
// arbitrary commands, queue deletion, service restart or member removal.
type RabbitMQProfile struct {
	Runtime         string   `json:"runtime"` // native, docker, podman
	ContainerMode   string   `json:"container_mode,omitempty"`
	ContainerOwner  string   `json:"container_owner,omitempty"`
	Container       string   `json:"container,omitempty"`
	ToolDirectory   string   `json:"tool_directory,omitempty"`
	BrokerUser      string   `json:"broker_user"`
	BrokerNode      string   `json:"broker_node"`
	ClusterName     string   `json:"cluster_name"`
	ExpectedVersion string   `json:"expected_version"`
	ExpectedNodes   []string `json:"expected_nodes"`
	TargetNode      string   `json:"target_node"`
	LongNames       bool     `json:"long_names,omitempty"`
	UseSudo         bool     `json:"use_sudo,omitempty"`
}

func validRabbitMQName(value string) bool {
	return value != "" && len(value) <= 255 && !strings.HasPrefix(value, "-") && strings.TrimSpace(value) != "" && strings.IndexFunc(value, unicode.IsControl) < 0
}

func (p *RabbitMQProfile) normalize() error {
	if p.Runtime != "native" && p.Runtime != "docker" && p.Runtime != "podman" {
		return errors.New("RabbitMQ requires explicit native/docker/podman runtime")
	}
	if p.Runtime == "native" {
		if p.Container != "" || p.ContainerMode != "" || p.ContainerOwner != "" {
			return errors.New("native RabbitMQ cannot select a container")
		}
		if p.ToolDirectory == "" {
			p.ToolDirectory = "/usr/sbin"
		}
	} else {
		if !containerName.MatchString(p.Container) {
			return errors.New("RabbitMQ runtime requires an exact container name or ID")
		}
		if p.ContainerMode == "" {
			p.ContainerMode = "rootful"
		}
		if p.ContainerOwner == "" {
			p.ContainerOwner = "root"
		}
		if p.ContainerMode != "rootful" && p.ContainerMode != "rootless" || !executionUser.MatchString(p.ContainerOwner) || p.ContainerMode == "rootful" && p.ContainerOwner != "root" || p.ContainerMode == "rootless" && (p.ContainerOwner == "root" || p.Runtime != "podman") {
			return errors.New("RabbitMQ container mode/owner mismatch; Docker uses the local rootful daemon")
		}
	}
	if p.ToolDirectory != "" && (!strings.HasPrefix(p.ToolDirectory, "/") || path.Clean(p.ToolDirectory) != p.ToolDirectory || strings.IndexFunc(p.ToolDirectory, unicode.IsControl) >= 0 || len(p.ToolDirectory) > 512) {
		return errors.New("RabbitMQ tool_directory must be a canonical absolute directory")
	}
	if p.BrokerUser == "" {
		p.BrokerUser = "rabbitmq"
	}
	if !executionUser.MatchString(p.BrokerUser) || !rabbitMQNode.MatchString(p.BrokerNode) || !rabbitMQNode.MatchString(p.TargetNode) || !validRabbitMQName(p.ClusterName) {
		return errors.New("RabbitMQ broker user/node, cluster name and explicit target node required")
	}
	if !rabbitMQVersion.MatchString(p.ExpectedVersion) {
		return errors.New("RabbitMQ requires an explicit tested 4.2.x expected_version")
	}
	if len(p.ExpectedNodes) < 3 || len(p.ExpectedNodes) > 7 {
		return errors.New("RabbitMQ requires 3..7 explicit cluster nodes")
	}
	p.ExpectedNodes = append([]string(nil), p.ExpectedNodes...)
	slices.Sort(p.ExpectedNodes)
	for i, node := range p.ExpectedNodes {
		if !rabbitMQNode.MatchString(node) || i > 0 && node == p.ExpectedNodes[i-1] {
			return errors.New("RabbitMQ cluster nodes must be distinct exact node names")
		}
	}
	if !slices.Contains(p.ExpectedNodes, p.BrokerNode) || !slices.Contains(p.ExpectedNodes, p.TargetNode) {
		return errors.New("RabbitMQ broker and target must belong to expected_nodes")
	}
	return nil
}

func (p RabbitMQProfile) ResourceScope() string {
	return fmt.Sprintf("broker-%x", sha256.Sum256([]byte(strings.Join([]string{p.Runtime, p.Container, p.ContainerMode, p.ContainerOwner, p.ClusterName}, "\x00"))))
}

func RabbitMQScopeID(cluster string, resource ResourceRef, streamID string) string {
	return fmt.Sprintf("rabbitmq-stream-%x", sha256.Sum256([]byte(strings.Join([]string{cluster, resource.Scope, resource.Namespace, resource.Name, streamID}, "\x00"))))
}

func ValidRabbitMQIdentity(p ServiceProfile, o ServiceObservation) bool {
	return p.RabbitMQ != nil && o.RabbitMQ != nil && o.RabbitMQ.StreamID != "" && o.RabbitMQ.TargetNode == p.RabbitMQ.TargetNode && o.InstanceID == RabbitMQScopeID(p.RabbitMQ.ClusterName, p.Resource, o.RabbitMQ.StreamID) && o.UID != nil && *o.UID == 0 && o.RuntimeVerified && o.Resource == p.Resource && o.ProfileVersion == p.Version && o.Error == ""
}

func HealthyRabbitMQObservation(p ServiceProfile, o ServiceObservation) bool {
	if !ValidRabbitMQIdentity(p, o) || o.State != "normal" || o.FunctionalState != "passed" || o.ConfigurationState != "valid" || o.RabbitMQ.RecoveryReady || o.RabbitMQ.Epoch < 1 || o.RabbitMQ.CommittedOffset < -1 || !slices.Contains(p.RabbitMQ.ExpectedNodes, o.RabbitMQ.Writer) {
		return false
	}
	for _, nodes := range [][]string{o.RabbitMQ.Members, o.RabbitMQ.Running} {
		values := append([]string(nil), nodes...)
		slices.Sort(values)
		if !slices.Equal(values, p.RabbitMQ.ExpectedNodes) {
			return false
		}
	}
	return true
}

func cloneRabbitMQProfile(p *RabbitMQProfile) *RabbitMQProfile {
	if p == nil {
		return nil
	}
	v := *p
	v.ExpectedNodes = append([]string(nil), p.ExpectedNodes...)
	return &v
}
