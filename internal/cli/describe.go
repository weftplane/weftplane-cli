package cli

// describe (design-cli §6.4): GET …/releases/{ns}/{name}/describe — the spec
// ReleaseDescribe envelope (release, definition, events). -o json emits the
// describe payload verbatim. The release id is the decision/audit linkage;
// Gate decisions surface read-only here — no new principal channels.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

func newDescribeCmd() *cobra.Command {
	var namespace string
	cmd := &cobra.Command{
		Use:   "describe <release>",
		Short: "Show a release's conditions, events, and AgentDefinition",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runDescribe(rt, cmd.Context(), args[0], namespace)
			})
		},
	}
	cmd.Flags().StringVarP(&namespace, "namespace", "n", "", "release namespace")
	return cmd
}

func runDescribe(rt *Runtime, ctx context.Context, refArg, nsFlag string) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	ns, name, err := parseReleaseRef(refArg, nsFlag)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	d, res, err := rt.Client.DescribeRelease(ctx, ws, ns, name)
	if err != nil {
		return PrintProblem(rt, err)
	}
	if rt.Out.Machine() {
		// §6.4: -o json emits the describe payload verbatim.
		return output.EmitResult(rt.Out, nil, json.RawMessage(res.Body))
	}

	rel := &d.Release
	outfln(rt, "name:       %s", rel.Name)
	outfln(rt, "namespace:  %s", rel.Namespace)
	ver := ""
	if rel.Artifact.Version != "" {
		ver = " (version " + rel.Artifact.Version + ")"
	}
	outfln(rt, "artifact:   %s@%s%s", rel.Artifact.Repository, shortDigest(rel.Artifact.Digest), ver)
	outfln(rt, "adapter:    %s · replicas %s", adapterOf(rel), replicasString(rel))
	outfln(rt, "revision:   %d", rel.Revision)
	if rel.ID != "" {
		outfln(rt, "id:         %s (decision/audit linkage)", rel.ID)
	}
	outfln(rt, "conditions:")
	ct := &output.Table{Headers: []string{"TYPE", "STATUS", "REASON", "MESSAGE"}}
	for _, c := range rel.Conditions {
		ct.Rows = append(ct.Rows, []string{c.Type, c.Status, c.Reason, c.Message})
	}
	if err := ct.WriteTo(rt.Out, rt.Out.Out); err != nil {
		return err
	}
	if len(d.Events) > 0 {
		outfln(rt, "events:")
		et := &output.Table{Headers: []string{"TYPE", "REASON", "COUNT", "LAST SEEN", "MESSAGE"}}
		for _, e := range d.Events {
			et.Rows = append(et.Rows, []string{e.Type, e.Reason, fmt.Sprint(e.Count), e.LastSeen, e.Message})
		}
		if err := et.WriteTo(rt.Out, rt.Out.Out); err != nil {
			return err
		}
	}
	if len(d.Definition) > 0 && string(d.Definition) != "null" {
		outfln(rt, "definition: %s", summarizeAgentDefinition(d.Definition))
	}
	return nil
}

func replicasString(rel *coreclient.Release) string {
	if rel.Runtime.Replicas == nil {
		return "1"
	}
	return fmt.Sprint(*rel.Runtime.Replicas)
}

// summarizeAgentDefinition renders the related AgentDefinition one-liner:
// name, model provider/model, description (§6.4: the related overlay).
func summarizeAgentDefinition(raw json.RawMessage) string {
	var ad struct {
		Name string `json:"name"`
		Spec struct {
			ModelProfile struct {
				Provider string `json:"provider"`
				Model    string `json:"model"`
			} `json:"modelProfile"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &ad); err != nil {
		return "(unrenderable payload)"
	}
	parts := []string{ad.Name}
	if ad.Spec.ModelProfile.Provider != "" || ad.Spec.ModelProfile.Model != "" {
		parts = append(parts, strings.TrimSpace(ad.Spec.ModelProfile.Provider+"/"+ad.Spec.ModelProfile.Model))
	}
	if len(parts) == 1 && parts[0] == "" {
		return "(unrenderable payload)"
	}
	return strings.Join(parts, " · ")
}
