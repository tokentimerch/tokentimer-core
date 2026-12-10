//go:build windows

package verifiedextraction

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

const storePreparationFixtureRole = "TT_TEST_STORE_PREPARATION_ROLE"

func TestStorePreparationJobFixture(t *testing.T) {
	switch os.Getenv(storePreparationFixtureRole) {
	case "leaf":
		time.Sleep(15 * time.Second)
	case "member":
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		leaf := exec.Command(self, "-test.run=^TestStorePreparationJobFixture$")
		leaf.Env = []string{storePreparationFixtureRole + "=leaf"}
		if err := leaf.Start(); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(os.Stdout, strconv.Itoa(os.Getpid()), strconv.Itoa(leaf.Process.Pid))
		if err := leaf.Wait(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStorePreparationJobCancellationPreservesOwnedProcessIdentity(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(self, "-test.run=^TestStorePreparationJobFixture$")
	child.Env = []string{storePreparationFixtureRole + "=member"}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	jobFinished := make(chan error, 1)
	memberPID := make(chan uint32, 1)
	go func() {
		jobFinished <- runContained(ctx, child, func() error {
			memberPID <- uint32(child.Process.Pid)
			return nil
		})
	}()
	type originalTree struct {
		member, leaf uint32
		err          error
	}
	ready := make(chan originalTree, 1)
	go func() {
		var tree originalTree
		_, tree.err = fmt.Fscan(stdout, &tree.member, &tree.leaf)
		ready <- tree
	}()

	var tree originalTree
	select {
	case tree = <-ready:
		if tree.err != nil || tree.member == 0 || tree.leaf == 0 || tree.member == tree.leaf ||
			tree.member != <-memberPID {
			t.Fatalf("fixture process tree not established: %v", tree.err)
		}
	case <-ctx.Done():
		t.Fatal("fixture process tree did not start")
	}

	handles := make([]windows.Handle, 0, 2)
	for _, pid := range []uint32{tree.member, tree.leaf} {
		handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(handle)
		if state, err := windows.WaitForSingleObject(handle, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
			t.Fatalf("the original fixture process was not live: %v", err)
		}
		handles = append(handles, handle)
	}

	cancel()
	select {
	case err := <-jobFinished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation of the owned job: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("native job did not confirm root process exit")
	}
	for _, process := range handles {
		if state, err := windows.WaitForSingleObject(process, 5000); err != nil || state != windows.WAIT_OBJECT_0 {
			t.Fatalf("an original fixture process did not drain: %v", err)
		}
	}
}
