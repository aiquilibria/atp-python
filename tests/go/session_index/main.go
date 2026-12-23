// A cross-implementation check of a session's record (spec §8.5, "A Task kept open"):
// the Proof of a Task R kept open across invocations, recorded by atp-python's
// atp.construct.sessions, read and checked with aiquilibria-desktop's verifier. Run by
// tests/construct/test_sessions_cross.py from inside the aiquilibria-desktop repository
// (go run <this file>), with one JSON object on standard input:
//
//	{"proof": <R's Proof>, "sketch": <R's committed Proof Sketch>,
//	 "agent_sketches": {<task_id>: <the agent Task's committed Proof Sketch>}}
//
// It checks R's Proof against its sketch (proof.Verify), reads the index
// (construct.SessionIndex), recomputes each agent Task's proof_hash from its sketch,
// and checks the index and the dependencies with construct.CheckSessionIndex. It prints
// {"turns": n} and exits 1 on any failure.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/aiquilibria/aiquilibria-desktop/construct"
	"github.com/aiquilibria/aiquilibria-desktop/proof"
)

type input struct {
	Proof         json.RawMessage         `json:"proof"`
	Sketch        proof.Sketch            `json:"sketch"`
	AgentSketches map[string]proof.Sketch `json:"agent_sketches"`
}

func run() error {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	var in input
	if err := json.Unmarshal(data, &in); err != nil {
		return fmt.Errorf("the input: %w", err)
	}
	if err := proof.Verify(in.Proof, in.Sketch); err != nil {
		return fmt.Errorf("R against its commit: %w", err)
	}
	index, err := construct.SessionIndex(in.Proof)
	if err != nil {
		return err
	}
	turns := make([]construct.TurnRecord, 0, len(index))
	for _, entry := range index {
		sketch, ok := in.AgentSketches[entry.TaskID]
		if !ok {
			return fmt.Errorf("no commit of the agent Task %s", entry.TaskID)
		}
		hash, err := sketch.ProofHash()
		if err != nil {
			return err
		}
		if hash != entry.ProofHash {
			return fmt.Errorf("the agent Task %s: recorded proof_hash %s, its commit's %s", entry.TaskID, entry.ProofHash, hash)
		}
		turns = append(turns, construct.TurnRecord{SystemURI: sketch.Metadata.SystemURI, TaskID: entry.TaskID, ProofHash: hash})
	}
	if err := construct.CheckSessionIndex(in.Proof, turns); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]int{"turns": len(turns)})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
