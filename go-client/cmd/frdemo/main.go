// Fr demo: a Go agent proposing through the Python sidecar.
//
// Flow: propose append -> a background "operator" approves via the API
// after 1s (in real use this is the console subprocess / a human) ->
// WaitVerified returns the verified payload -> execute locally.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	guardedagent "github.com/GitTanish/guarded-agent/go-client"
)

func main() {
	ctx := context.Background()
	// Split tokens: GUARDED_AGENT_PROPOSER_TOKEN / _APPROVER_TOKEN when the
	// server is role-split; GUARDED_AGENT_TOKEN legacy fallback.
	client := &guardedagent.Client{
		BaseURL:       os.Getenv("GUARDED_AGENT_URL"), // e.g. http://127.0.0.1:8765
		Token:         os.Getenv("GUARDED_AGENT_TOKEN"),
		ProposerToken: os.Getenv("GUARDED_AGENT_PROPOSER_TOKEN"),
		ApproverToken: os.Getenv("GUARDED_AGENT_APPROVER_TOKEN"),
	}
	if client.BaseURL == "" {
		client.BaseURL = "http://127.0.0.1:8765"
	}
	if err := client.Health(ctx); err != nil {
		fmt.Println("health:", err)
		os.Exit(1)
	}
	fmt.Println("sidecar healthy")

	action := map[string]any{
		"tool":    "append_file",
		"path":    "fr-go.txt",
		"content": "hello from Go via the Python sidecar\n",
	}
	proposal, err := client.Propose(ctx, "append_file", action,
		"append greeting proposed by go-agent", "go-agent", 120)
	if err != nil {
		fmt.Println("propose:", err)
		os.Exit(1)
	}
	fmt.Println("proposed:", proposal.RequestID, proposal.Status, proposal.ActionDigest[:12])

	// Operator: approve after a beat (server signs with its approver key).
	go func() {
		time.Sleep(time.Second)
		if err := client.Approve(ctx, proposal.RequestID, "operator@fr-test", ""); err != nil {
			fmt.Println("approve:", err)
		} else {
			fmt.Println("approved by operator (server-side signature)")
		}
	}()

	verified, err := client.WaitVerified(ctx, proposal.RequestID,
		250*time.Millisecond, 60*time.Second)
	if err != nil {
		fmt.Println("wait verified:", err)
		os.Exit(1)
	}
	fmt.Println("verified payload:", string(verified.Action))

	var decided struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(verified.Action, &decided); err != nil {
		fmt.Println("unmarshal verified action:", err)
		os.Exit(1)
	}
	f, err := os.OpenFile(decided.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Println("open output:", err)
		os.Exit(1)
	}
	if _, err := f.WriteString(decided.Content); err != nil {
		fmt.Println("write:", err)
		os.Exit(1)
	}
	f.Close()
	fmt.Println("executed locally:", decided.Path)
}
