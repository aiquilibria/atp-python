// A cross-implementation check of the Proof archive (atp-python's
// atp.construct.archive_service) with aiquilibria-desktop's clients: construct.HTTPArchive
// uploads, challenge.Client retrieves and verifies. Run by
// tests/construct/test_archive_cross.py from inside the aiquilibria-desktop repository
// (go run <this file>), with the addresses of a local Exchange and archive:
//
//	ATP_TEST_EXCHANGE_URL  the Exchange (plain HTTP on this host)
//	ATP_TEST_ARCHIVE_URL   the archive, {url}/proofs/{task_id} and POST {url}
//	ATP_TEST_ARCHIVE_DID   the archive's DID
//
// It prints one JSON object with what it stored, and exits 1 on any failure.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/aiquilibria/aiquilibria-desktop/challenge"
	"github.com/aiquilibria/aiquilibria-desktop/construct"
	"github.com/aiquilibria/aiquilibria-desktop/exchange"
	"github.com/aiquilibria/aiquilibria-desktop/keys"
	"github.com/aiquilibria/aiquilibria-desktop/proof"
)

type system struct {
	key *keys.PrivateKey
	reg *exchange.Registration
}

func register(ctx context.Context, ex *exchange.Client, name, kind, url string) (*system, error) {
	key, err := keys.GeneratePrivateKey(keys.MLDSA65, "k1")
	if err != nil {
		return nil, err
	}
	reg, err := ex.Register(ctx, exchange.RegisterRequest{
		Name: name, Type: kind, URL: url, ProofTTLSeconds: 3600,
	}, []keys.Signer{key})
	if err != nil {
		return nil, fmt.Errorf("register %s: %w", name, err)
	}
	return &system{key: key, reg: reg}, nil
}

func build(s *system, kind, taskID, answer string) (*proof.Proof, []byte, error) {
	invocation, err := proof.BuildInvocation(proof.InvocationParams{Query: "what is stored? — 東京", Source: "agent"})
	if err != nil {
		return nil, nil, err
	}
	outcome, err := proof.BuildOutcome(proof.OutcomeParams{Response: answer})
	if err != nil {
		return nil, nil, err
	}
	p, err := proof.Build(proof.Params{
		SystemURI: s.reg.SystemURI, SystemType: kind, TaskID: taskID,
		Invocation: invocation, Outcome: outcome,
		Timestamp: time.Now().UTC(), TTL: time.Hour,
	})
	if err != nil {
		return nil, nil, err
	}
	raw, err := p.JSON()
	return p, raw, err
}

// roundTrip stores a Proof of s in the archive, commits it, and has challenger
// retrieve and verify it at the archive (the url s registered).
func roundTrip(ctx context.Context, ex *exchange.Client, s, challenger *system, kind, archiveURL, archiveDID string) (map[string]any, error) {
	taskID := proof.NewTaskID()
	p, raw, err := build(s, kind, taskID, "the Proof, exactly as stored")
	if err != nil {
		return nil, err
	}
	archive := &construct.HTTPArchive{URL: archiveURL, DID: archiveDID, ConstructDID: s.reg.DID, Signer: s.key}
	// Store, then commit. The same bytes again are accepted; other bytes are not.
	if err := archive.Put(ctx, taskID, raw); err != nil {
		return nil, fmt.Errorf("upload: %w", err)
	}
	if err := archive.Put(ctx, taskID, raw); err != nil {
		return nil, fmt.Errorf("upload of the same bytes again: %w", err)
	}
	_, other, err := build(s, kind, taskID, "another Proof of the same Task")
	if err != nil {
		return nil, err
	}
	var refused *construct.ArchiveError
	if err := archive.Put(ctx, taskID, other); !errors.As(err, &refused) || refused.Retryable {
		return nil, fmt.Errorf("other bytes for a stored task: want a refusal that is not retried, got %v", err)
	}
	if _, err := ex.Commit(ctx, s.key, s.reg.SystemID, p.Sketch()); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}
	// Evidence restarts retention (spec v0.3 §5.1): the archive keeps the Proof longer,
	// unchanged; a Task it holds no Proof of cannot be kept longer (not retried).
	retainUntil := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	if err := archive.Retain(ctx, taskID, retainUntil); err != nil {
		return nil, fmt.Errorf("retain: %w", err)
	}
	var unknown *construct.ArchiveError
	if err := archive.Retain(ctx, proof.NewTaskID(), retainUntil); !errors.As(err, &unknown) || unknown.Retryable {
		return nil, fmt.Errorf("retain of an unknown task: want a refusal that is not retried, got %v", err)
	}

	client := &challenge.Client{Signer: challenger.key, DID: challenger.reg.DID}
	registered, err := ex.System(ctx, s.reg.SystemID)
	if err != nil {
		return nil, err
	}
	request := challenge.Request{URL: registered.URL, Target: s.reg.DID, TaskID: taskID}
	result, err := client.ChallengeAndVerify(ctx, ex, request, false)
	if err != nil {
		return nil, fmt.Errorf("challenge: %w", err)
	}
	if !result.Verified {
		return nil, fmt.Errorf("the Proof did not verify: %s", result.Message)
	}
	if !bytes.Equal(result.Raw, raw) {
		return nil, errors.New("the archive returned other bytes than were uploaded")
	}

	// A Task the system never stored: not found, not expired.
	request.TaskID = proof.NewTaskID()
	var rpc *challenge.RPCError
	if _, err := client.Challenge(ctx, request); !errors.As(err, &rpc) || rpc.Code != -32001 {
		return nil, fmt.Errorf("unknown task: want -32001, got %v", err)
	}
	return map[string]any{
		"system_id": s.reg.SystemID, "task_id": taskID, "proof": string(raw), "refused": refused.Message,
		"retain_until": retainUntil.Unix(),
	}, nil
}

func run() (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	archiveURL, archiveDID := os.Getenv("ATP_TEST_ARCHIVE_URL"), os.Getenv("ATP_TEST_ARCHIVE_DID")
	ex, err := exchange.New(exchange.Options{BaseURL: os.Getenv("ATP_TEST_EXCHANGE_URL"), APIKey: "test-key"})
	if err != nil {
		return nil, err
	}
	// A local Construct and an agent it runs both register the archive as their
	// url; a third system challenges them.
	local, err := register(ctx, ex, "go-laptop", proof.SystemConstruct, archiveURL)
	if err != nil {
		return nil, err
	}
	agent, err := register(ctx, ex, "go-claude-code", proof.SystemAgent, archiveURL)
	if err != nil {
		return nil, err
	}
	// Every registration carries the url at which its Challenges are answered (spec
	// §4.5); the challenger's is not this archive.
	challenger, err := register(ctx, ex, "go-reviewer", proof.SystemAgent, "https://go-reviewer.test/challenge")
	if err != nil {
		return nil, err
	}
	var stored []map[string]any
	for _, c := range []struct {
		s    *system
		kind string
	}{{local, proof.SystemConstruct}, {agent, proof.SystemAgent}} {
		entry, err := roundTrip(ctx, ex, c.s, challenger, c.kind, archiveURL, archiveDID)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.kind, err)
		}
		stored = append(stored, entry)
	}

	// A system of another organization (its url is not this archive) is refused.
	_, raw, err := build(challenger, proof.SystemAgent, proof.NewTaskID(), "not ours")
	if err != nil {
		return nil, err
	}
	foreign := &construct.HTTPArchive{URL: archiveURL, DID: archiveDID, ConstructDID: challenger.reg.DID, Signer: challenger.key}
	var refused *construct.ArchiveError
	if err := foreign.Put(ctx, proof.NewTaskID(), raw); !errors.As(err, &refused) || refused.Retryable {
		return nil, fmt.Errorf("a foreign system's upload: want a refusal, got %v", err)
	}
	return map[string]any{"stored": stored}, nil
}

func main() {
	out, err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}
