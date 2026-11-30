package museumworker

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
)

const PlanOutputName = "plan-output.json"
const MaxPlanOutputBytes = 16 << 20

func IsPlanShow(args []string) bool {
	return slices.Equal(args, []string{"show", "-json", "/artifacts/review.tfplan"})
}

// RunCommand keeps structured output separate from the log tail. The file is
// written by the host and is never mounted into the OpenTofu container.
func RunCommand(cmd *exec.Cmd, privateDir string, capturePlan bool) error {
	if !capturePlan {
		return cmd.Run()
	}
	p := filepath.Join(privateDir, PlanOutputName)
	file, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	output := &planOutput{file: file}
	cmd.Stdout = output
	runErr := cmd.Run()
	closeErr := file.Close()
	if output.overflow {
		runErr = errors.New("Plan JSON이 16 MiB 한도를 초과했습니다")
	}
	err = errors.Join(runErr, closeErr)
	if err != nil {
		_ = os.Remove(p)
	}
	return err
}

type planOutput struct {
	file     *os.File
	size     int
	overflow bool
}

func (w *planOutput) Write(p []byte) (int, error) {
	if len(p) > MaxPlanOutputBytes-w.size {
		w.overflow = true
		// Drain the rest to let the command exit and clean up normally.
		return len(p), nil
	}
	if w.overflow {
		return len(p), nil
	}
	n, err := w.file.Write(p)
	w.size += n
	return n, err
}
