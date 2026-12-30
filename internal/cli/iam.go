package cli

// iam is the CLI view over Core's workspace administration surface
// (design-cli §5.2 iam; Core C1 §5.2): workspaces, projects, role bindings,
// service accounts, and API tokens. Authorization stays server-side.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

const maxTokenLifetime = 365 * 24 * time.Hour

func newIAMCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "iam",
		Short: "Workspace, role-binding, service-account, and API-token administration",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	cmd.AddCommand(
		newIAMWorkspacesCmd(),
		newIAMProjectsCmd(),
		newIAMBindingsCmd(),
		newIAMServiceAccountsCmd(),
		newIAMAPITokensCmd(),
	)
	return cmd
}

// ---- workspaces ----

func newIAMWorkspacesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "workspaces",
		Short: "Manage workspaces",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	var displayName string
	create := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a workspace (requires platform-admin scope)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runIAMWorkspaceCreate(rt, cmd.Context(), args[0], displayName)
			})
		},
	}
	create.Flags().StringVar(&displayName, "display-name", "", "human-readable workspace display name")
	cmd.AddCommand(create)
	return cmd
}

func runIAMWorkspaceCreate(rt *Runtime, ctx context.Context, name, displayName string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return exitErr(output.ExitError, errors.New("workspace name is required"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := rt.Client.CreateWorkspaceWithOptions(ctx, coreclient.WorkspaceCreate{
		Name: name, DisplayName: strings.TrimSpace(displayName),
	})
	if err != nil {
		return PrintProblem(rt, err)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		t := &output.Table{
			Headers: []string{"ID", "NAME", "DISPLAY NAME", "STATUS"},
			Rows:    [][]string{{ws.ID, ws.Name, ws.DisplayName, ws.Status}},
		}
		return t.WriteTo(rt.Out, w)
	}, ws)
}

// ---- projects ----

func newIAMProjectsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "projects",
		Short: "Manage workspace projects",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	create := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a project in the active workspace",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runIAMProjectCreate(rt, cmd.Context(), args[0])
			})
		},
	}
	cmd.AddCommand(create)
	return cmd
}

func runIAMProjectCreate(rt *Runtime, ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return exitErr(output.ExitError, errors.New("project name is required"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	p, err := rt.Client.CreateProject(ctx, ws, name)
	if err != nil {
		return PrintProblem(rt, err)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		t := &output.Table{
			Headers: []string{"ID", "NAME", "NAMESPACE", "STATUS"},
			Rows:    [][]string{{p.ID, p.Name, p.Namespace, p.Status}},
		}
		return t.WriteTo(rt.Out, w)
	}, p)
}

// ---- role bindings ----

type iamBindingOpts struct {
	Scope        string
	Role         string
	CustomRoleID string
	Subject      string
	Project      string
	Resource     string
	Limit        int
	Cursor       string
}

func addBindingFlags(cmd *cobra.Command, o *iamBindingOpts) {
	cmd.Flags().StringVar(&o.Scope, "scope", "workspace", "binding scope: platform|workspace|project|resource")
	cmd.Flags().StringVar(&o.Role, "role", "", "built-in role name")
	cmd.Flags().StringVar(&o.CustomRoleID, "custom-role-id", "", "custom role UUID (mutually exclusive with --role)")
	cmd.Flags().StringVar(&o.Subject, "subject", "", "subject as {user|group|sa}:<uuid>")
	cmd.Flags().StringVar(&o.Project, "project", "", "project slug (required for project/resource scope)")
	cmd.Flags().StringVar(&o.Resource, "resource", "", "resource kind/namespace/name (resource scope)")
}

func newIAMBindingsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bindings",
		Short: "Manage role bindings",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	grantOpts := &iamBindingOpts{}
	grant := &cobra.Command{
		Use:   "grant",
		Short: "Grant a role binding",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runIAMBindingGrant(rt, cmd.Context(), *grantOpts)
			})
		},
	}
	addBindingFlags(grant, grantOpts)
	cmd.AddCommand(grant)

	listOpts := &iamBindingOpts{}
	list := &cobra.Command{
		Use:   "list",
		Short: "List role bindings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runIAMBindingList(rt, cmd.Context(), *listOpts)
			})
		},
	}
	addBindingFlags(list, listOpts)
	list.Flags().IntVar(&listOpts.Limit, "limit", 0, "maximum bindings to return")
	list.Flags().StringVar(&listOpts.Cursor, "cursor", "", "resume from a previous page's nextCursor")
	cmd.AddCommand(list)

	revokeOpts := &iamBindingOpts{}
	revoke := &cobra.Command{
		Use:   "revoke [<binding-id>]",
		Short: "Revoke one role binding by id, or matching bindings by subject/role",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := ""
			if len(args) == 1 {
				id = args[0]
			}
			return Run(func(rt *Runtime) error {
				return runIAMBindingRevoke(rt, cmd.Context(), id, *revokeOpts)
			})
		},
	}
	addBindingFlags(revoke, revokeOpts)
	cmd.AddCommand(revoke)
	return cmd
}

func normalizeBindingScope(scope string) (string, error) {
	scope = strings.ToLower(strings.TrimSpace(scope))
	switch scope {
	case "platform", "workspace", "project", "resource":
		return scope, nil
	default:
		return "", exitErr(output.ExitError, fmt.Errorf("invalid --scope %q (want platform|workspace|project|resource)", scope))
	}
}

func parseBindingRole(role, customRoleID string, required bool) (*coreclient.RoleRef, error) {
	role = strings.TrimSpace(role)
	customRoleID = strings.TrimSpace(customRoleID)
	switch {
	case role != "" && customRoleID != "":
		return nil, exitErr(output.ExitError, errors.New("--role and --custom-role-id are mutually exclusive"))
	case role == "" && customRoleID == "":
		if required {
			return nil, exitErr(output.ExitError, errors.New("one of --role or --custom-role-id is required"))
		}
		return nil, nil
	case customRoleID != "" && !uuidRe.MatchString(customRoleID):
		return nil, exitErr(output.ExitError, fmt.Errorf("--custom-role-id %q must be a UUID", customRoleID))
	}
	return &coreclient.RoleRef{Name: role, CustomRoleID: customRoleID}, nil
}

func parseBindingSubject(raw string, required bool) (*coreclient.Subject, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if required {
			return nil, exitErr(output.ExitError, errors.New("--subject is required ({user|group|sa}:<uuid>)"))
		}
		return nil, nil
	}
	typ, id, ok := strings.Cut(raw, ":")
	if !ok {
		return nil, exitErr(output.ExitError, fmt.Errorf("invalid --subject %q (want {user|group|sa}:<uuid>)", raw))
	}
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "user":
		typ = "user"
	case "group":
		typ = "group"
	case "sa", "service_account", "service-account", "serviceaccount":
		typ = "service_account"
	default:
		return nil, exitErr(output.ExitError, fmt.Errorf("invalid --subject type %q (want user|group|sa)", typ))
	}
	id = strings.TrimSpace(id)
	if !uuidRe.MatchString(id) {
		return nil, exitErr(output.ExitError, fmt.Errorf("invalid --subject id %q: must be a UUID", id))
	}
	return &coreclient.Subject{Type: typ, ID: id}, nil
}

// bindingScopeGeometry resolves the workspace and project path segments for a
// scope and rejects flags that do not belong to that scope.
func bindingScopeGeometry(rt *Runtime, o iamBindingOpts) (scope, ws, project string, err error) {
	scope, err = normalizeBindingScope(o.Scope)
	if err != nil {
		return "", "", "", err
	}
	project = strings.TrimSpace(o.Project)
	resource := strings.TrimSpace(o.Resource)
	if scope == "platform" {
		if project != "" || resource != "" {
			return "", "", "", exitErr(output.ExitError, errors.New("--project/--resource do not apply to platform scope"))
		}
		return scope, "", "", nil
	}
	ws, err = workspaceOrErr(rt)
	if err != nil {
		return "", "", "", err
	}
	switch scope {
	case "workspace":
		if project != "" || resource != "" {
			return "", "", "", exitErr(output.ExitError, errors.New("--project/--resource require project or resource scope"))
		}
	case "project":
		if project == "" {
			return "", "", "", exitErr(output.ExitError, errors.New("--project is required for project scope"))
		}
		if resource != "" {
			return "", "", "", exitErr(output.ExitError, errors.New("--resource only applies to resource scope"))
		}
	case "resource":
		if project == "" {
			return "", "", "", exitErr(output.ExitError, errors.New("--project is required for resource scope"))
		}
		if resource == "" {
			return "", "", "", exitErr(output.ExitError, errors.New("--resource is required for resource scope (kind/namespace/name)"))
		}
	}
	return scope, ws, project, nil
}

func bindingMatches(b coreclient.RoleBinding, scope string, role *coreclient.RoleRef, subject *coreclient.Subject, resource string) bool {
	if b.Scope != scope {
		return false
	}
	if resource != "" && b.Resource != resource {
		return false
	}
	if role != nil {
		if role.Name != "" && b.Role.Name != role.Name {
			return false
		}
		if role.CustomRoleID != "" && b.Role.CustomRoleID != role.CustomRoleID {
			return false
		}
	}
	if subject != nil {
		if !strings.EqualFold(b.Subject.Type, subject.Type) || !strings.EqualFold(b.Subject.ID, subject.ID) {
			return false
		}
	}
	return true
}

func roleBindingRoleLabel(r coreclient.RoleRef) string {
	if r.Name != "" {
		return r.Name
	}
	if r.CustomRoleID != "" {
		return "custom:" + r.CustomRoleID
	}
	return ""
}

func roleBindingSubjectLabel(s coreclient.Subject) string {
	if s.Type == "" && s.ID == "" {
		return ""
	}
	return s.Type + ":" + s.ID
}

func roleBindingTargetLabel(b coreclient.RoleBinding) string {
	switch b.Scope {
	case "platform":
		return "platform"
	case "workspace":
		if b.Workspace != "" {
			return "workspace/" + b.Workspace
		}
		return "workspace"
	case "project":
		if b.Project != "" {
			return "project/" + b.Project
		}
		return "project"
	case "resource":
		if b.Project != "" && b.Resource != "" {
			return "project/" + b.Project + "/" + b.Resource
		}
		if b.Resource != "" {
			return b.Resource
		}
		return "resource"
	default:
		return b.Scope
	}
}

func renderRoleBindings(rt *Runtime, items []coreclient.RoleBinding) error {
	rows := make([][]string, 0, len(items))
	for _, b := range items {
		rows = append(rows, []string{
			b.ID, b.Scope, roleBindingRoleLabel(b.Role), roleBindingSubjectLabel(b.Subject),
			roleBindingTargetLabel(b), b.CreatedAt,
		})
	}
	t := &output.Table{
		Headers: []string{"ID", "SCOPE", "ROLE", "SUBJECT", "TARGET", "CREATED"},
		Rows:    rows,
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

func runIAMBindingGrant(rt *Runtime, ctx context.Context, o iamBindingOpts) error {
	scope, ws, project, err := bindingScopeGeometry(rt, o)
	if err != nil {
		return err
	}
	role, err := parseBindingRole(o.Role, o.CustomRoleID, true)
	if err != nil {
		return err
	}
	subject, err := parseBindingSubject(o.Subject, true)
	if err != nil {
		return err
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	req := coreclient.RoleBindingCreate{
		Scope:    scope,
		Project:  project,
		Resource: strings.TrimSpace(o.Resource),
		Role:     *role,
		Subject:  *subject,
	}
	b, err := rt.Client.GrantRoleBinding(ctx, ws, project, req)
	if err != nil {
		return PrintProblem(rt, err)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		t := &output.Table{
			Headers: []string{"ID", "SCOPE", "ROLE", "SUBJECT", "TARGET", "CREATED"},
			Rows: [][]string{{
				b.ID, b.Scope, roleBindingRoleLabel(b.Role), roleBindingSubjectLabel(b.Subject),
				roleBindingTargetLabel(*b), b.CreatedAt,
			}},
		}
		return t.WriteTo(rt.Out, w)
	}, b)
}

func fetchRoleBindings(ctx context.Context, rt *Runtime, scope, ws, project, cursor string, limit int, match func(coreclient.RoleBinding) bool) ([]coreclient.RoleBinding, string, error) {
	explicitCursor := cursor != ""
	items := make([]coreclient.RoleBinding, 0)
	seenCursor := map[string]bool{}
	next := ""
	for {
		remaining := 0
		if limit > 0 {
			remaining = limit - len(items)
			if remaining <= 0 {
				break
			}
		}
		var (
			page *coreclient.RoleBindingList
			err  error
		)
		switch scope {
		case "platform":
			page, err = rt.Client.PlatformRoleBindings(ctx, cursor, remaining)
		case "workspace":
			page, err = rt.Client.WorkspaceRoleBindingsPage(ctx, ws, cursor, remaining)
		case "project", "resource":
			page, err = rt.Client.ProjectRoleBindings(ctx, ws, project, cursor, remaining)
		default:
			return nil, "", exitErr(output.ExitError, fmt.Errorf("invalid binding scope %q", scope))
		}
		if err != nil {
			return nil, "", err
		}
		next = page.NextCursor
		for _, b := range page.Items {
			if match != nil && !match(b) {
				continue
			}
			items = append(items, b)
			if limit > 0 && len(items) >= limit {
				break
			}
		}
		if explicitCursor || (limit > 0 && len(items) >= limit) {
			return items, next, nil
		}
		if page.NextCursor == "" || page.NextCursor == cursor || seenCursor[page.NextCursor] {
			if page.NextCursor == cursor || seenCursor[page.NextCursor] {
				next = ""
			}
			return items, next, nil
		}
		seenCursor[page.NextCursor] = true
		cursor = page.NextCursor
	}
	return items, next, nil
}

func runIAMBindingList(rt *Runtime, ctx context.Context, o iamBindingOpts) error {
	scope, err := normalizeBindingScope(o.Scope)
	if err != nil {
		return err
	}
	// List accepts an optional --resource filter only for resource scope.
	if strings.TrimSpace(o.Resource) != "" && scope != "resource" {
		return exitErr(output.ExitError, errors.New("--resource filter only applies to resource scope"))
	}
	role, err := parseBindingRole(o.Role, o.CustomRoleID, false)
	if err != nil {
		return err
	}
	subject, err := parseBindingSubject(o.Subject, false)
	if err != nil {
		return err
	}
	var ws, project string
	if scope == "platform" {
		if strings.TrimSpace(o.Project) != "" {
			return exitErr(output.ExitError, errors.New("--project does not apply to platform scope"))
		}
	} else {
		ws, err = workspaceOrErr(rt)
		if err != nil {
			return err
		}
	}
	if scope == "project" || scope == "resource" {
		project = strings.TrimSpace(o.Project)
		if project == "" {
			return exitErr(output.ExitError, errors.New("--project is required for project/resource scope"))
		}
	} else if strings.TrimSpace(o.Project) != "" {
		return exitErr(output.ExitError, errors.New("--project only applies to project/resource scope"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	items, next, err := fetchRoleBindings(ctx, rt, scope, ws, project, o.Cursor, o.Limit, func(b coreclient.RoleBinding) bool {
		return bindingMatches(b, scope, role, subject, strings.TrimSpace(o.Resource))
	})
	if err != nil {
		return PrintProblem(rt, err)
	}
	result := &coreclient.RoleBindingList{Items: items, NextCursor: next, TotalEstimate: len(items)}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		return renderRoleBindings(rt, items)
	}, result)
}

func runIAMBindingRevoke(rt *Runtime, ctx context.Context, bindingID string, o iamBindingOpts) error {
	bindingID = strings.TrimSpace(bindingID)
	scope, err := normalizeBindingScope(o.Scope)
	if err != nil {
		return err
	}
	if bindingID != "" {
		// Revoke-by-id uses the path geometry for the binding's scope.
		var ws, project string
		if scope != "platform" {
			ws, err = workspaceOrErr(rt)
			if err != nil {
				return err
			}
		}
		if scope == "project" || scope == "resource" {
			project = strings.TrimSpace(o.Project)
			if project == "" {
				return exitErr(output.ExitError, errors.New("--project is required for project/resource scope"))
			}
		} else if strings.TrimSpace(o.Project) != "" {
			return exitErr(output.ExitError, errors.New("--project only applies to project/resource scope"))
		}
		if strings.TrimSpace(o.Resource) != "" && scope != "resource" {
			return exitErr(output.ExitError, errors.New("--resource only applies to resource scope"))
		}
		if err := requireServer(rt); err != nil {
			return err
		}
		if err := rt.Client.DeleteRoleBinding(ctx, scope, ws, project, bindingID); err != nil {
			return PrintProblem(rt, err)
		}
		result := map[string]string{"revoked": bindingID, "scope": scope}
		return output.EmitResult(rt.Out, func(w io.Writer) error {
			_, err := fmt.Fprintf(w, "revoked role binding %s\n", bindingID)
			return err
		}, result)
	}

	if scope != "resource" && strings.TrimSpace(o.Resource) != "" {
		return exitErr(output.ExitError, errors.New("--resource only applies to resource scope"))
	}
	subject, err := parseBindingSubject(o.Subject, true)
	if err != nil {
		return err
	}
	role, err := parseBindingRole(o.Role, o.CustomRoleID, false)
	if err != nil {
		return err
	}
	var ws, project string
	if scope != "platform" {
		ws, err = workspaceOrErr(rt)
		if err != nil {
			return err
		}
	}
	if scope == "project" || scope == "resource" {
		project = strings.TrimSpace(o.Project)
		if project == "" {
			return exitErr(output.ExitError, errors.New("--project is required for project/resource scope"))
		}
	} else if strings.TrimSpace(o.Project) != "" {
		return exitErr(output.ExitError, errors.New("--project only applies to project/resource scope"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	all, _, err := fetchRoleBindings(ctx, rt, scope, ws, project, "", 0, nil)
	if err != nil {
		return PrintProblem(rt, err)
	}
	var matched []coreclient.RoleBinding
	seen := map[string]bool{}
	for _, b := range all {
		if !bindingMatches(b, scope, role, subject, strings.TrimSpace(o.Resource)) {
			continue
		}
		if !seen[b.ID] {
			seen[b.ID] = true
			matched = append(matched, b)
		}
	}
	if len(matched) == 0 {
		return exitErr(output.ExitError, errors.New("no matching role binding found"))
	}
	revoked := make([]string, 0, len(matched))
	var failures []string
	for _, b := range matched {
		if err := rt.Client.DeleteRoleBinding(ctx, scope, ws, project, b.ID); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", b.ID, err))
			continue
		}
		revoked = append(revoked, b.ID)
	}
	if len(failures) > 0 {
		return exitErr(output.ExitError, fmt.Errorf("revoked %d of %d matching bindings; failed: %s", len(revoked), len(matched), strings.Join(failures, "; ")))
	}
	result := map[string]any{"revoked": revoked, "scope": scope}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "revoked %d role binding(s)\n", len(revoked))
		return err
	}, result)
}

// ---- service accounts ----

func newIAMServiceAccountsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "service-accounts",
		Short: "Manage workspace service accounts",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	var description string
	create := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a service account in the active workspace (no default bindings)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runIAMServiceAccountCreate(rt, cmd.Context(), args[0], description)
			})
		},
	}
	create.Flags().StringVar(&description, "description", "", "optional service-account description")
	cmd.AddCommand(create)
	return cmd
}

func runIAMServiceAccountCreate(rt *Runtime, ctx context.Context, name, description string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return exitErr(output.ExitError, errors.New("service-account name is required"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	sa, err := rt.Client.CreateServiceAccount(ctx, ws, name, strings.TrimSpace(description))
	if err != nil {
		return PrintProblem(rt, err)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		t := &output.Table{
			Headers: []string{"ID", "WORKSPACE ID", "NAME", "STATUS", "DESCRIPTION", "CREATED"},
			Rows:    [][]string{{sa.ID, sa.WorkspaceID, sa.Name, sa.Status, sa.Description, sa.CreatedAt}},
		}
		return t.WriteTo(rt.Out, w)
	}, sa)
}

// ---- api tokens ----

type iamTokenRow struct {
	ServiceAccountID string  `json:"serviceAccountId"`
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	TokenPrefix      string  `json:"tokenPrefix"`
	ExpiresAt        string  `json:"expiresAt,omitempty"`
	LastUsedAt       *string `json:"lastUsedAt"`
	CreatedAt        string  `json:"createdAt,omitempty"`
}

type iamTokenListView struct {
	Items         []iamTokenRow `json:"items"`
	NextCursor    string        `json:"nextCursor,omitempty"`
	TotalEstimate int           `json:"totalEstimate"`
}

type iamTokenListOpts struct {
	SA     string
	Limit  int
	Cursor string
}

type iamTokenCreateOpts struct {
	SA        string
	Name      string
	ExpiresIn string
}

type iamTokenRotateOpts struct {
	SA        string
	Name      string
	ExpiresIn string
	TokenIDs  []string
}

type apiTokenCreatedView struct {
	ServiceAccountID string   `json:"serviceAccountId"`
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	TokenPrefix      string   `json:"tokenPrefix"`
	ExpiresAt        string   `json:"expiresAt"`
	CreatedAt        string   `json:"createdAt,omitempty"`
	TokenShown       bool     `json:"tokenShown"`
	RevokedTokenIDs  []string `json:"revokedTokenIds,omitempty"`
}

func newIAMAPITokensCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "api-tokens",
		Short: "Manage service-account API tokens (wfp_)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	listOpts := &iamTokenListOpts{}
	list := &cobra.Command{
		Use:   "list",
		Short: "List API token metadata (prefix only; never the secret)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runIAMAPITokensList(rt, cmd.Context(), *listOpts)
			})
		},
	}
	list.Flags().StringVar(&listOpts.SA, "sa", "", "service-account id (omit to list across the workspace)")
	list.Flags().IntVar(&listOpts.Limit, "limit", 0, "maximum tokens to return")
	list.Flags().StringVar(&listOpts.Cursor, "cursor", "", "resume from a previous page's nextCursor")
	cmd.AddCommand(list)

	createOpts := &iamTokenCreateOpts{}
	create := &cobra.Command{
		Use:   "create",
		Short: "Create an API token (the new token is shown once on an interactive terminal)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runIAMAPITokensCreate(rt, cmd.Context(), *createOpts)
			})
		},
	}
	create.Flags().StringVar(&createOpts.SA, "sa", "", "service-account id (required)")
	create.Flags().StringVar(&createOpts.Name, "name", "default", "token name")
	create.Flags().StringVar(&createOpts.ExpiresIn, "expires-in", "", "token lifetime (e.g. 90d, 720h; default Core 90d, max 365d)")
	cmd.AddCommand(create)

	rotateOpts := &iamTokenRotateOpts{}
	rotate := &cobra.Command{
		Use:   "rotate",
		Short: "Mint a replacement API token and revoke the old one(s) (CLI-side create+revoke pairing)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runIAMAPITokensRotate(rt, cmd.Context(), *rotateOpts)
			})
		},
	}
	rotate.Flags().StringVar(&rotateOpts.SA, "sa", "", "service-account id (required)")
	rotate.Flags().StringVar(&rotateOpts.Name, "name", "", "new token name (default: existing token's name, else \"default\")")
	rotate.Flags().StringVar(&rotateOpts.ExpiresIn, "expires-in", "", "new token lifetime (e.g. 90d, 720h; default Core 90d, max 365d)")
	rotate.Flags().StringArrayVar(&rotateOpts.TokenIDs, "token-id", nil, "old token id to revoke (repeatable; default: all existing tokens)")
	cmd.AddCommand(rotate)

	var deleteSA string
	var deleteYes bool
	del := &cobra.Command{
		Use:   "delete <token-id>",
		Short: "Revoke an API token (destructive; requires --yes or a TTY confirmation)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runIAMAPITokensDelete(rt, cmd.Context(), args[0], deleteSA, deleteYes)
			})
		},
	}
	del.Flags().StringVar(&deleteSA, "sa", "", "service-account id (optional; resolved from the token id when omitted)")
	del.Flags().BoolVarP(&deleteYes, "yes", "y", false, "confirm deletion without prompting")
	cmd.AddCommand(del)
	return cmd
}

func parseTokenExpiry(expiresIn string) (*time.Time, error) {
	raw := strings.TrimSpace(expiresIn)
	if raw == "" {
		return nil, nil
	}
	var d time.Duration
	if strings.HasSuffix(raw, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(raw, "d"))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid --expires-in %q (examples: 90d, 720h)", expiresIn)
		}
		if n > 365 {
			return nil, errors.New("--expires-in exceeds the 365d maximum")
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		d, err = time.ParseDuration(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid --expires-in %q (examples: 90d, 720h)", expiresIn)
		}
		if d <= 0 {
			return nil, errors.New("--expires-in must be positive")
		}
		if d > maxTokenLifetime {
			return nil, errors.New("--expires-in exceeds the 365d maximum")
		}
	}
	at := nowFunc().Add(d)
	return &at, nil
}

func tokenRows(saID string, items []coreclient.APIToken) []iamTokenRow {
	rows := make([]iamTokenRow, 0, len(items))
	for _, t := range items {
		rows = append(rows, iamTokenRow{
			ServiceAccountID: saID, ID: t.ID, Name: t.Name, TokenPrefix: t.TokenPrefix,
			ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt, CreatedAt: t.CreatedAt,
		})
	}
	return rows
}

func renderTokenRows(rt *Runtime, rows []iamTokenRow) error {
	out := make([][]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, []string{
			r.ServiceAccountID, r.ID, r.Name, r.TokenPrefix, r.ExpiresAt, deref(r.LastUsedAt), r.CreatedAt,
		})
	}
	t := &output.Table{
		Headers: []string{"SA", "ID", "NAME", "PREFIX", "EXPIRES", "LAST USED", "CREATED"},
		Rows:    out,
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

func listAllServiceAccounts(ctx context.Context, rt *Runtime, ws string) ([]coreclient.ServiceAccount, error) {
	all := make([]coreclient.ServiceAccount, 0)
	cursor := ""
	for {
		page, err := rt.Client.ListServiceAccounts(ctx, ws, cursor, 0)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextCursor == "" || page.NextCursor == cursor {
			return all, nil
		}
		cursor = page.NextCursor
	}
}

func fetchAllAPITokens(ctx context.Context, rt *Runtime, ws, saID, cursor string, limit int) ([]coreclient.APIToken, string, int, error) {
	all := make([]coreclient.APIToken, 0)
	seenCursor := map[string]bool{}
	next := ""
	total := 0
	for {
		remaining := 0
		if limit > 0 {
			remaining = limit - len(all)
			if remaining <= 0 {
				break
			}
		}
		page, err := rt.Client.ListAPITokens(ctx, ws, saID, cursor, remaining)
		if err != nil {
			return nil, "", 0, err
		}
		if total == 0 && page.TotalEstimate > 0 {
			total = page.TotalEstimate
		}
		all = append(all, page.Items...)
		next = page.NextCursor
		if limit > 0 && len(all) >= limit {
			break
		}
		if page.NextCursor == "" || page.NextCursor == cursor || seenCursor[page.NextCursor] {
			if page.NextCursor == cursor || seenCursor[page.NextCursor] {
				next = ""
			}
			break
		}
		seenCursor[page.NextCursor] = true
		cursor = page.NextCursor
	}
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, next, total, nil
}

func runIAMAPITokensList(rt *Runtime, ctx context.Context, o iamTokenListOpts) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	saID := strings.TrimSpace(o.SA)
	view := iamTokenListView{Items: make([]iamTokenRow, 0)}
	if saID != "" {
		items, next, total, err := fetchAllAPITokens(ctx, rt, ws, saID, o.Cursor, o.Limit)
		if err != nil {
			return PrintProblem(rt, err)
		}
		view.Items = tokenRows(saID, items)
		view.NextCursor = next
		view.TotalEstimate = total
		if view.TotalEstimate == 0 {
			view.TotalEstimate = len(view.Items)
		}
	} else {
		if o.Cursor != "" {
			return exitErr(output.ExitError, errors.New("--cursor requires --sa"))
		}
		sas, err := listAllServiceAccounts(ctx, rt, ws)
		if err != nil {
			return PrintProblem(rt, err)
		}
		for _, sa := range sas {
			remaining := 0
			if o.Limit > 0 {
				remaining = o.Limit - len(view.Items)
				if remaining <= 0 {
					break
				}
			}
			items, _, _, err := fetchAllAPITokens(ctx, rt, ws, sa.ID, "", remaining)
			if err != nil {
				return PrintProblem(rt, err)
			}
			view.Items = append(view.Items, tokenRows(sa.ID, items)...)
		}
		if o.Limit > 0 && len(view.Items) > o.Limit {
			view.Items = view.Items[:o.Limit]
		}
		view.TotalEstimate = len(view.Items)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		return renderTokenRows(rt, view.Items)
	}, view)
}

func emitAPITokenCreated(rt *Runtime, view *apiTokenCreatedView, rawToken string) error {
	// §7 reveal-once: the raw token is written only to an interactive
	// terminal's stdout, never to machine output or logs.
	willShow := rawToken != "" && rt.Out.IsTTY && !rt.Out.Machine() && !rt.Out.Quiet
	view.TokenShown = willShow
	if !rt.Out.Quiet {
		err := output.EmitResult(rt.Out, func(w io.Writer) error {
			t := &output.Table{
				Headers: []string{"ID", "SA", "NAME", "PREFIX", "EXPIRES", "CREATED"},
				Rows: [][]string{{
					view.ID, view.ServiceAccountID, view.Name, view.TokenPrefix, view.ExpiresAt, view.CreatedAt,
				}},
			}
			return t.WriteTo(rt.Out, w)
		}, view)
		if err != nil {
			return err
		}
	}
	if willShow {
		_, err := fmt.Fprintf(rt.Out.Out, "\nAPI token (shown once; copy it now):\n%s\n", rawToken)
		return err
	}
	if rawToken != "" && (!rt.Out.Machine() || rt.Out.Quiet) {
		fmt.Fprintln(rt.Out.ErrOut, "note: the API token is shown only once on an interactive terminal; it was not printed here")
	}
	return nil
}

func runIAMAPITokensCreate(rt *Runtime, ctx context.Context, o iamTokenCreateOpts) error {
	saID := strings.TrimSpace(o.SA)
	if saID == "" {
		return exitErr(output.ExitError, errors.New("--sa is required"))
	}
	name := strings.TrimSpace(o.Name)
	if name == "" {
		name = "default"
	}
	expiresAt, err := parseTokenExpiry(o.ExpiresIn)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	created, err := rt.Client.CreateAPIToken(ctx, ws, saID, name, expiresAt)
	if err != nil {
		return PrintProblem(rt, err)
	}
	view := &apiTokenCreatedView{
		ServiceAccountID: saID, ID: created.ID, Name: created.Name,
		TokenPrefix: created.TokenPrefix, ExpiresAt: created.ExpiresAt, CreatedAt: created.CreatedAt,
	}
	return emitAPITokenCreated(rt, view, created.Token)
}

func runIAMAPITokensRotate(rt *Runtime, ctx context.Context, o iamTokenRotateOpts) error {
	saID := strings.TrimSpace(o.SA)
	if saID == "" {
		return exitErr(output.ExitError, errors.New("--sa is required"))
	}
	expiresAt, err := parseTokenExpiry(o.ExpiresIn)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	existing, _, _, err := fetchAllAPITokens(ctx, rt, ws, saID, "", 0)
	if err != nil {
		return PrintProblem(rt, err)
	}
	name := strings.TrimSpace(o.Name)
	if name == "" {
		if len(existing) > 0 && strings.TrimSpace(existing[0].Name) != "" {
			name = existing[0].Name
		} else {
			name = "default"
		}
	}
	oldIDs := make([]string, 0, len(existing))
	if len(o.TokenIDs) > 0 {
		seen := map[string]bool{}
		for _, id := range o.TokenIDs {
			id = strings.TrimSpace(id)
			if id != "" && !seen[id] {
				seen[id] = true
				oldIDs = append(oldIDs, id)
			}
		}
	} else {
		for _, t := range existing {
			oldIDs = append(oldIDs, t.ID)
		}
	}
	created, err := rt.Client.CreateAPIToken(ctx, ws, saID, name, expiresAt)
	if err != nil {
		return PrintProblem(rt, err)
	}
	revoked := make([]string, 0, len(oldIDs))
	var failures []string
	for _, id := range oldIDs {
		if err := rt.Client.RevokeAPIToken(ctx, ws, saID, id); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", id, err))
			continue
		}
		revoked = append(revoked, id)
	}
	if len(failures) > 0 {
		rollback := fmt.Sprintf("rollback of new token %s succeeded", created.ID)
		if rerr := rt.Client.RevokeAPIToken(ctx, ws, saID, created.ID); rerr != nil {
			rollback = fmt.Sprintf("rollback of new token %s failed: %v", created.ID, rerr)
		}
		return exitErr(output.ExitError, fmt.Errorf("failed to revoke old token(s): %s; %s", strings.Join(failures, "; "), rollback))
	}
	view := &apiTokenCreatedView{
		ServiceAccountID: saID, ID: created.ID, Name: created.Name,
		TokenPrefix: created.TokenPrefix, ExpiresAt: created.ExpiresAt, CreatedAt: created.CreatedAt,
		RevokedTokenIDs: revoked,
	}
	if err := emitAPITokenCreated(rt, view, created.Token); err != nil {
		return err
	}
	if !rt.Out.Machine() && !rt.Out.Quiet {
		switch {
		case len(revoked) > 0:
			fmt.Fprintf(rt.Out.Out, "revoked %d old token(s): %s\n", len(revoked), strings.Join(revoked, ", "))
		case len(oldIDs) == 0:
			fmt.Fprintln(rt.Out.Out, "no prior tokens to revoke")
		}
	}
	return nil
}

func findServiceAccountForToken(ctx context.Context, rt *Runtime, ws, tokenID string) (string, error) {
	sas, err := listAllServiceAccounts(ctx, rt, ws)
	if err != nil {
		return "", err
	}
	matches := make([]string, 0, 1)
	for _, sa := range sas {
		items, _, _, err := fetchAllAPITokens(ctx, rt, ws, sa.ID, "", 0)
		if err != nil {
			return "", err
		}
		for _, t := range items {
			if strings.EqualFold(t.ID, tokenID) {
				matches = append(matches, sa.ID)
				break
			}
		}
	}
	switch len(matches) {
	case 0:
		return "", exitErr(output.ExitError, fmt.Errorf("API token %q not found in any workspace service account; pass --sa", tokenID))
	case 1:
		return matches[0], nil
	default:
		return "", exitErr(output.ExitError, fmt.Errorf("API token %q matched multiple service accounts; pass --sa", tokenID))
	}
}

func runIAMAPITokensDelete(rt *Runtime, ctx context.Context, tokenID, saID string, yes bool) error {
	tokenID = strings.TrimSpace(tokenID)
	if tokenID == "" {
		return exitErr(output.ExitError, errors.New("token id is required"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	resolvedSA := strings.TrimSpace(saID)
	if resolvedSA == "" {
		resolvedSA, err = findServiceAccountForToken(ctx, rt, ws, tokenID)
		if err != nil {
			return PrintProblem(rt, err)
		}
	}
	if err := confirmWrite(rt, yes, fmt.Sprintf("delete API token %s from workspace %s? [y/N] ", tokenID, ws)); err != nil {
		return err
	}
	if err := rt.Client.RevokeAPIToken(ctx, ws, resolvedSA, tokenID); err != nil {
		return PrintProblem(rt, err)
	}
	result := map[string]string{"deleted": tokenID, "serviceAccountId": resolvedSA}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "deleted API token %s (service account %s)\n", tokenID, resolvedSA)
		return err
	}, result)
}
