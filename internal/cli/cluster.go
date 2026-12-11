package cli

// Cluster and agent lifecycle (design-cli §6.6; design-core §6.6). The
// `cluster register`/`agent install` kubeconfig leg is one of the two D-13
// REST-only exceptions: the CLI writes the one-time bootstrap Secret and the
// pinned platform CA into the target cluster, then prints the helm command.
// Tokens travel via kubectl stdin only — never argv, never output.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

// helmRun is the helm exec seam; tests replace it with a recorder.
var helmRun = func(args ...string) (stdout, stderr []byte, err error) {
	cmd := exec.Command("helm", args...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	return []byte(out.String()), []byte(errb.String()), err
}

var helmLookPath = exec.LookPath

// clusterInstallOpts is the shared install-plan input for `cluster register`
// and `agent install`.
type clusterInstallOpts struct {
	Kubeconfig        string
	Namespace         string
	SecretName        string
	PlatformNamespace string
	HubEndpoint       string
	APIServerCIDR     string
	APIServerPort     int
	HubCIDR           string
	StorageClass      string
	Labels            []string
	Print             bool
	Install           bool
}

func newClusterCmd() *cobra.Command {
	c := &cobra.Command{Use: "cluster", Short: "Register and manage workload clusters"}
	c.AddCommand(
		newClusterRegisterCmd(),
		newClusterListCmd(),
		newClusterDeleteCmd(),
		newClusterRotateTokenCmd(),
		newClusterMapIdentityCmd(),
		newClusterIdentitiesCmd(),
		newClusterUnmapIdentityCmd(),
	)
	return c
}

func newAgentCmd() *cobra.Command {
	c := &cobra.Command{Use: "agent", Short: "Install or inspect the workload-cluster agent"}
	c.AddCommand(newAgentInstallCmd(), newAgentStatusCmd())
	return c
}

func addInstallFlags(cmd *cobra.Command, o *clusterInstallOpts, withInstall bool) {
	cmd.Flags().StringVar(&o.Kubeconfig, "kubeconfig", "", "kubeconfig path for the target cluster (kubectl default otherwise)")
	cmd.Flags().StringVar(&o.Namespace, "namespace", o.Namespace, "agent install namespace")
	cmd.Flags().StringVar(&o.SecretName, "secret-name", o.SecretName, "bootstrap Secret name")
	cmd.Flags().StringVar(&o.PlatformNamespace, "platform-namespace", o.PlatformNamespace, "namespace holding the platform CA Secret")
	cmd.Flags().StringVar(&o.HubEndpoint, "hub-endpoint", "", "Core hub endpoint host:port (default weftplane-core.<platform-namespace>.svc:9443)")
	cmd.Flags().StringVar(&o.APIServerCIDR, "apiserver-cidr", "", "kube-apiserver CIDR (computed from the control-plane node InternalIP when empty)")
	cmd.Flags().IntVar(&o.APIServerPort, "apiserver-port", o.APIServerPort, "kube-apiserver port")
	cmd.Flags().StringVar(&o.HubCIDR, "hub-cidr", "", "hub egress CIDR (computed from Core pod node podCIDRs when empty)")
	cmd.Flags().StringVar(&o.StorageClass, "storage-class", "", "credential PVC StorageClass (computed from the default StorageClass when empty)")
	cmd.Flags().StringArrayVar(&o.Labels, "labels", nil, "cluster label k=v (repeatable)")
	cmd.Flags().BoolVar(&o.Print, "print", false, "print the install plan without writing the Secret/ConfigMap or running helm")
	if withInstall {
		cmd.Flags().BoolVar(&o.Install, "install", false, "run helm upgrade --install after staging the bootstrap material")
	}
}

func newClusterRegisterCmd() *cobra.Command {
	var name string
	o := &clusterInstallOpts{
		Namespace: "wp-demo", SecretName: "weftplane-bootstrap",
		PlatformNamespace: "weftplane-system", APIServerPort: 6443,
	}
	cmd := &cobra.Command{
		Use:   "register --name NAME",
		Short: "Register a workload cluster and stage the agent bootstrap material",
		Long: `Register a workload cluster with Core (POST /v1/clusters), stage the
one-time bootstrap token as a Secret in the agent namespace, copy the pinned
platform CA into a ConfigMap, and print the helm command that installs the
agent.

This verb touches a kubeconfig directly (the D-13 REST-only exception) — it
never echoes the one-time token. Pass --install to run helm after staging.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				if strings.TrimSpace(name) == "" {
					return exitErr(output.ExitError, errors.New("--name is required"))
				}
				return runClusterRegister(rt, name, o)
			})
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "cluster name (required)")
	addInstallFlags(cmd, o, true)
	return cmd
}

func runClusterRegister(rt *Runtime, name string, o *clusterInstallOpts) error {
	if err := validateInstallFlags(o); err != nil {
		return err
	}
	labels, err := parseLabels(o.Labels)
	if err != nil {
		return err
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	if _, err := requireCredentials(rt); err != nil {
		return err
	}
	reg, err := rt.Client.CreateCluster(context.Background(), name, labels)
	if err != nil {
		if statusOf(err) == http.StatusConflict {
			perr := PrintProblem(rt, err)
			fmt.Fprintf(os.Stderr, "suggestion: cluster %q already exists — rotate its bootstrap token: wftctl cluster rotate-token %s --namespace %s --secret-name %s\n", name, name, o.Namespace, o.SecretName)
			return perr
		}
		return PrintProblem(rt, err)
	}
	return finishClusterInstall(rt, reg, name, o)
}

func newClusterListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List registered clusters",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runClusterList(rt)
			})
		},
	}
}

func runClusterList(rt *Runtime) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	if _, err := requireCredentials(rt); err != nil {
		return err
	}
	list, err := rt.Client.ListClusters(context.Background())
	if err != nil {
		return PrintProblem(rt, err)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		t := &output.Table{Headers: []string{"NAME", "STATUS", "LAST SEEN", "AGENT VERSION", "CREATED"}}
		for _, c := range list.Items {
			t.Rows = append(t.Rows, []string{c.Name, c.Status, c.LastSeenAt, c.AgentVersion, c.CreatedAt})
		}
		return t.WriteTo(rt.Out, w)
	}, list)
}

func newClusterDeleteCmd() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "delete NAME --yes",
		Short: "Delete a cluster (revokes its agent cert and bootstrap tokens)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runClusterDelete(rt, args[0], yes)
			})
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	return cmd
}

func runClusterDelete(rt *Runtime, name string, yes bool) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	if _, err := requireCredentials(rt); err != nil {
		return err
	}
	if err := confirmWrite(rt, yes, fmt.Sprintf("delete cluster %s? this revokes the agent cert and all bootstrap tokens within 60s [y/N]: ", name)); err != nil {
		return err
	}
	if err := rt.Client.DeleteCluster(context.Background(), name); err != nil {
		return PrintProblem(rt, err)
	}
	fmt.Fprintf(rt.Out.Out, "deleted cluster %s (agent cert and bootstrap tokens revoked)\n", name)
	return nil
}

func newClusterRotateTokenCmd() *cobra.Command {
	var namespace, secretName, kubeconfig string
	cmd := &cobra.Command{
		Use:   "rotate-token NAME --namespace NS [--secret-name S] [--kubeconfig K]",
		Short: "Rotate a cluster's one-time bootstrap token and stage it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runClusterRotateToken(rt, args[0], namespace, secretName, kubeconfig)
			})
		},
	}
	cmd.Flags().StringVar(&namespace, "namespace", "", "agent install namespace (required)")
	cmd.Flags().StringVar(&secretName, "secret-name", "weftplane-bootstrap", "bootstrap Secret name")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "kubeconfig path for the target cluster")
	return cmd
}

func runClusterRotateToken(rt *Runtime, name, namespace, secretName, kubeconfig string) error {
	if strings.TrimSpace(namespace) == "" {
		return exitErr(output.ExitError, errors.New("--namespace is required (agent install namespace)"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	if _, err := requireCredentials(rt); err != nil {
		return err
	}
	rot, err := rt.Client.RotateClusterToken(context.Background(), name)
	if err != nil {
		return PrintProblem(rt, err)
	}
	if err := stageBootstrapSecret(kubeconfig, namespace, secretName, rot.BootstrapToken); err != nil {
		return err
	}
	fmt.Fprintf(rt.Out.Out, "rotated bootstrap token for cluster %s and staged Secret %s/%s\n", name, namespace, secretName)
	fmt.Fprintln(os.Stderr, "the agent must re-bootstrap: restart the agent pod or re-run wftctl agent install")
	return nil
}

func newAgentInstallCmd() *cobra.Command {
	var clusterName string
	var wait bool
	var waitTimeout time.Duration
	o := &clusterInstallOpts{
		Namespace: "wp-demo", SecretName: "weftplane-bootstrap",
		PlatformNamespace: "weftplane-system", APIServerPort: 6443,
	}
	cmd := &cobra.Command{
		Use:   "install --cluster NAME",
		Short: "Register the cluster (if needed) and install the agent",
		Long: `Register the workload cluster with Core (on 409, rotate the token), stage
the bootstrap Secret and platform CA, then run the agent helm chart. With
--wait, poll GET /v1/clusters/{name} until the agent reports connected.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				if strings.TrimSpace(clusterName) == "" {
					return exitErr(output.ExitError, errors.New("--cluster is required"))
				}
				if o.Print && wait {
					return exitErr(output.ExitError, errors.New("--print and --wait are mutually exclusive"))
				}
				return runAgentInstall(rt, clusterName, o, wait, waitTimeout)
			})
		},
	}
	cmd.Flags().StringVar(&clusterName, "cluster", "", "cluster name (required)")
	addInstallFlags(cmd, o, false)
	cmd.Flags().BoolVar(&wait, "wait", false, "poll until the cluster reports connected")
	cmd.Flags().DurationVar(&waitTimeout, "wait-timeout", 5*time.Minute, "timeout for --wait")
	return cmd
}

func runAgentInstall(rt *Runtime, name string, o *clusterInstallOpts, wait bool, timeout time.Duration) error {
	if err := validateInstallFlags(o); err != nil {
		return err
	}
	labels, err := parseLabels(o.Labels)
	if err != nil {
		return err
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	if _, err := requireCredentials(rt); err != nil {
		return err
	}
	reg, err := rt.Client.CreateCluster(context.Background(), name, labels)
	if err != nil {
		if statusOf(err) == http.StatusConflict {
			perr := PrintProblem(rt, err)
			fmt.Fprintf(os.Stderr, "suggestion: cluster %q already exists — rotate its bootstrap token: wftctl cluster rotate-token %s --namespace %s --secret-name %s\n", name, name, o.Namespace, o.SecretName)
			return perr
		}
		return PrintProblem(rt, err)
	}
	o.Install = !o.Print
	if err := finishClusterInstall(rt, reg, name, o); err != nil {
		return err
	}
	if o.Print {
		return nil
	}
	if wait {
		return waitForClusterConnected(rt, name, timeout)
	}
	return nil
}

func newAgentStatusCmd() *cobra.Command {
	var clusterName string
	cmd := &cobra.Command{
		Use:   "status --cluster NAME",
		Short: "Show one cluster's agent status",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runAgentStatus(rt, clusterName)
			})
		},
	}
	cmd.Flags().StringVar(&clusterName, "cluster", "", "cluster name (required)")
	return cmd
}

func runAgentStatus(rt *Runtime, clusterName string) error {
	if strings.TrimSpace(clusterName) == "" {
		return exitErr(output.ExitError, errors.New("--cluster is required"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	if _, err := requireCredentials(rt); err != nil {
		return err
	}
	cl, err := rt.Client.GetCluster(context.Background(), clusterName)
	if err != nil {
		return PrintProblem(rt, err)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		t := &output.Table{Headers: []string{"NAME", "STATUS", "LAST SEEN", "AGENT VERSION"}}
		t.Rows = append(t.Rows, []string{cl.Name, cl.Status, cl.LastSeenAt, cl.AgentVersion})
		return t.WriteTo(rt.Out, w)
	}, cl)
}

// --- identity mapping (design-core §4.3 iam.k8s_identity_mappings) ---

func newClusterMapIdentityCmd() *cobra.Command {
	var cluster, principal, userID string
	cmd := &cobra.Command{
		Use:   "map-identity --cluster NAME --principal P --user-id UUID",
		Short: "Map a k8s principal to a platform user on a cluster",
		Long: `Map a raw Kubernetes userInfo principal (for example
system:serviceaccount:ci:deployer) to a platform user UUID on one cluster.
The Core API requires the platform user UUID; find it with ` + "`wftctl whoami`" + `
(principal.id) or in the Console.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runClusterMapIdentity(rt, cluster, principal, userID)
			})
		},
	}
	cmd.Flags().StringVar(&cluster, "cluster", "", "cluster name (required)")
	cmd.Flags().StringVar(&principal, "principal", "", "raw k8s principal (required)")
	cmd.Flags().StringVar(&userID, "user-id", "", "platform user UUID from wftctl whoami or the Console (required)")
	return cmd
}

func newClusterIdentitiesCmd() *cobra.Command {
	var cluster string
	cmd := &cobra.Command{
		Use:   "identities --cluster NAME",
		Short: "List a cluster's identity mappings",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runClusterIdentities(rt, cluster)
			})
		},
	}
	cmd.Flags().StringVar(&cluster, "cluster", "", "cluster name (required)")
	return cmd
}

func newClusterUnmapIdentityCmd() *cobra.Command {
	var cluster, principal string
	cmd := &cobra.Command{
		Use:   "unmap-identity --cluster NAME --principal P",
		Short: "Remove a cluster's identity mapping",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return runClusterUnmapIdentity(rt, cluster, principal)
			})
		},
	}
	cmd.Flags().StringVar(&cluster, "cluster", "", "cluster name (required)")
	cmd.Flags().StringVar(&principal, "principal", "", "raw k8s principal (required)")
	return cmd
}

func runClusterMapIdentity(rt *Runtime, cluster, principal, userID string) error {
	if strings.TrimSpace(cluster) == "" || strings.TrimSpace(principal) == "" {
		return exitErr(output.ExitError, errors.New("--cluster and --principal are required"))
	}
	if strings.TrimSpace(userID) == "" {
		return exitErr(output.ExitError, errors.New("--user-id is required (the platform user UUID from wftctl whoami or the Console)"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	if _, err := requireCredentials(rt); err != nil {
		return err
	}
	m, err := rt.Client.CreateIdentityMapping(context.Background(), cluster, principal, userID)
	if err != nil {
		return PrintProblem(rt, err)
	}
	fmt.Fprintf(rt.Out.Out, "mapped %s -> user %s on cluster %s\n", m.K8sPrincipal, userID, m.ClusterName)
	return nil
}

func runClusterIdentities(rt *Runtime, cluster string) error {
	if strings.TrimSpace(cluster) == "" {
		return exitErr(output.ExitError, errors.New("--cluster is required"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	if _, err := requireCredentials(rt); err != nil {
		return err
	}
	list, err := rt.Client.ListIdentityMappings(context.Background(), cluster)
	if err != nil {
		return PrintProblem(rt, err)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		t := &output.Table{Headers: []string{"PRINCIPAL", "USER ID", "CREATED BY", "CREATED"}}
		for _, m := range list.Items {
			user := "(deny)"
			if m.PrincipalID != nil {
				user = *m.PrincipalID
			}
			t.Rows = append(t.Rows, []string{m.K8sPrincipal, user, m.CreatedBy, m.CreatedAt})
		}
		return t.WriteTo(rt.Out, w)
	}, list)
}

func runClusterUnmapIdentity(rt *Runtime, cluster, principal string) error {
	if strings.TrimSpace(cluster) == "" || strings.TrimSpace(principal) == "" {
		return exitErr(output.ExitError, errors.New("--cluster and --principal are required"))
	}
	if err := requireServer(rt); err != nil {
		return err
	}
	if _, err := requireCredentials(rt); err != nil {
		return err
	}
	if err := rt.Client.DeleteIdentityMapping(context.Background(), cluster, principal); err != nil {
		return PrintProblem(rt, err)
	}
	fmt.Fprintf(rt.Out.Out, "removed identity mapping %s on cluster %s\n", principal, cluster)
	return nil
}

// --- install plan ---

func validateInstallFlags(o *clusterInstallOpts) error {
	if o.Print && o.Install {
		return exitErr(output.ExitError, errors.New("--print and --install are mutually exclusive"))
	}
	return nil
}

func parseLabels(pairs []string) (map[string]string, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(pairs))
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, exitErr(output.ExitError, fmt.Errorf("invalid --labels value %q (want k=v)", p))
		}
		out[k] = v
	}
	return out, nil
}

// finishClusterInstall resolves computed defaults, stages the bootstrap
// Secret and platform CA (unless --print), prints only non-sensitive facts,
// and runs helm when requested.
func finishClusterInstall(rt *Runtime, reg *coreclient.ClusterRegistered, name string, o *clusterInstallOpts) error {
	hub := o.HubEndpoint
	if hub == "" {
		hub = fmt.Sprintf("weftplane-core.%s.svc:9443", o.PlatformNamespace)
	}
	apiCIDR, hubCIDR, storage, warns, err := resolveInstallDefaults(o)
	if err != nil {
		return err
	}
	for _, w := range warns {
		fmt.Fprintln(os.Stderr, "warning: "+w)
	}
	helmArgs := helmInstallArgs(name, o.Namespace, o.SecretName, hub, apiCIDR, o.APIServerPort, hubCIDR, storage)

	staged := false
	if !o.Print {
		if err := stageBootstrapSecret(o.Kubeconfig, o.Namespace, o.SecretName, reg.BootstrapToken); err != nil {
			return err
		}
		if err := copyPlatformCA(o.Kubeconfig, o.PlatformNamespace, o.Namespace); err != nil {
			return err
		}
		staged = true
	}

	fmt.Fprintf(rt.Out.Out, "cluster %s (%s) registered — status %s\n", reg.Name, reg.ID, reg.Status)
	if staged {
		fmt.Fprintf(rt.Out.Out, "  bootstrap Secret: %s/%s (one-time token staged)\n", o.Namespace, o.SecretName)
		fmt.Fprintf(rt.Out.Out, "  platform CA:      ConfigMap %s/weftplane-platform-ca\n", o.Namespace)
	} else {
		fmt.Fprintf(rt.Out.Out, "  bootstrap Secret: %s/%s (NOT staged — --print)\n", o.Namespace, o.SecretName)
		fmt.Fprintf(rt.Out.Out, "  platform CA:      ConfigMap %s/weftplane-platform-ca (NOT staged — --print)\n", o.Namespace)
	}
	fmt.Fprintf(rt.Out.Out, "  hub endpoint:     %s\n", hub)
	fmt.Fprintf(rt.Out.Out, "  apiserver CIDR:   %s:%d\n", apiCIDR, o.APIServerPort)
	fmt.Fprintf(rt.Out.Out, "  hub CIDR:         %s\n", hubCIDR)
	if storage != "" {
		fmt.Fprintf(rt.Out.Out, "  storage class:    %s\n", storage)
	} else {
		fmt.Fprintln(rt.Out.Out, "  storage class:    (cluster default)")
	}
	fmt.Fprintf(rt.Out.Out, "  helm: helm %s\n", shellJoin(helmArgs))

	if o.Print {
		fmt.Fprintln(os.Stderr, "warning: --print skipped the Secret/ConfigMap writes and helm; the one-time token was not staged — rotate a fresh token (wftctl cluster rotate-token) before installing")
		return nil
	}
	if o.Install {
		return runHelmInstall(rt, helmArgs, o.Namespace)
	}
	fmt.Fprintln(os.Stderr, "bootstrap material staged; run the printed helm command to install the agent (or re-run with --install)")
	return nil
}

func helmInstallArgs(name, namespace, secretName, hub, apiserverCIDR string, apiserverPort int, hubCIDR, storageClass string) []string {
	args := []string{
		"upgrade", "--install", "weftplane-agent",
		"oci://ghcr.io/weftplane/weftplane-agent",
		"--version", "1.0.3",
		"-n", namespace, "--create-namespace",
		"--set", "hub.endpoint=" + hub,
		"--set", "hub.ca.configMapRef.name=weftplane-platform-ca",
		"--set", "cluster.name=" + name,
		"--set", "cluster.bootstrapSecretRef.name=" + secretName,
		"--set", "networkPolicy.apiserverCidr=" + apiserverCIDR,
		"--set", "networkPolicy.apiserverPort=" + strconv.Itoa(apiserverPort),
		"--set", "networkPolicy.hubCidr=" + hubCIDR,
	}
	if storageClass != "" {
		args = append(args, "--set", "credentials.storageClass="+storageClass)
	}
	return args
}

func runHelmInstall(rt *Runtime, args []string, namespace string) error {
	if _, err := helmLookPath("helm"); err != nil {
		return exitErr(output.ExitError, errors.New("helm not found on PATH — install helm or run the printed command manually"))
	}
	out, errb, err := helmRun(args...)
	if err != nil {
		msg := strings.TrimSpace(string(errb))
		if msg == "" {
			msg = err.Error()
		}
		return exitErr(output.ExitError, fmt.Errorf("helm install failed: %s", store.Redact(msg)))
	}
	if len(out) > 0 {
		fmt.Fprint(rt.Out.Out, string(out))
	}
	fmt.Fprintf(rt.Out.Out, "agent installed in namespace %s\n", namespace)
	return nil
}

// shellJoin renders argv for display; values with whitespace are quoted.
func shellJoin(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t\"'") {
			parts[i] = strconv.Quote(a)
		} else {
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}

// --- kube manifests and default computation ---

type kubeMeta struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace"`
}

type kubeManifest struct {
	APIVersion string            `yaml:"apiVersion"`
	Kind       string            `yaml:"kind"`
	Metadata   kubeMeta          `yaml:"metadata"`
	Type       string            `yaml:"type,omitempty"`
	Data       map[string]string `yaml:"data,omitempty"`
}

// stageBootstrapSecret writes the one-time token as an Opaque Secret via
// `kubectl apply -f -` (stdin). The token never appears in argv or output.
func stageBootstrapSecret(kubeconfig, namespace, name, token string) error {
	if token == "" {
		return exitErr(output.ExitError, errors.New("cluster registration returned an empty bootstrap token"))
	}
	m := kubeManifest{
		APIVersion: "v1", Kind: "Secret",
		Metadata: kubeMeta{Name: name, Namespace: namespace},
		Type:     "Opaque",
		Data:     map[string]string{"token": base64.StdEncoding.EncodeToString([]byte(token))},
	}
	b, err := yaml.Marshal(m)
	if err != nil {
		return err
	}
	_, err = runKubectl(kubeconfig, b, "-n", namespace, "apply", "-f", "-")
	return err
}

// copyPlatformCA copies Secret <platformNS>/weftplane-platform-ca key ca.crt
// into ConfigMap <namespace>/weftplane-platform-ca key ca.crt.
func copyPlatformCA(kubeconfig, platformNS, namespace string) error {
	ca, err := readKubeSecretKey(kubeconfig, platformNS, "weftplane-platform-ca", "ca.crt")
	if err != nil {
		return fmt.Errorf("copy platform CA: %w", err)
	}
	m := kubeManifest{
		APIVersion: "v1", Kind: "ConfigMap",
		Metadata: kubeMeta{Name: "weftplane-platform-ca", Namespace: namespace},
		Data:     map[string]string{"ca.crt": ca},
	}
	b, err := yaml.Marshal(m)
	if err != nil {
		return err
	}
	_, err = runKubectl(kubeconfig, b, "-n", namespace, "apply", "-f", "-")
	return err
}

type nodeList struct {
	Items []nodeItem `json:"items"`
}

type nodeItem struct {
	Metadata struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		PodCIDR  string   `json:"podCIDR"`
		PodCIDRs []string `json:"podCIDRs"`
	} `json:"spec"`
	Status struct {
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
	} `json:"status"`
}

// resolveInstallDefaults fills empty flags from the target cluster. Only the
// values that are still empty trigger kubectl calls.
func resolveInstallDefaults(o *clusterInstallOpts) (apiCIDR, hubCIDR, storage string, warns []string, err error) {
	apiCIDR, hubCIDR, storage = o.APIServerCIDR, o.HubCIDR, o.StorageClass
	var nodes nodeList
	if apiCIDR == "" || hubCIDR == "" {
		out, kerr := runKubectl(o.Kubeconfig, nil, "get", "nodes", "-o", "json")
		if kerr != nil {
			return "", "", "", nil, kerr
		}
		if uerr := json.Unmarshal(out, &nodes); uerr != nil {
			return "", "", "", nil, fmt.Errorf("parse nodes: %w", uerr)
		}
		if len(nodes.Items) == 0 {
			return "", "", "", nil, exitErr(output.ExitError, errors.New("no nodes found in the target cluster"))
		}
	}
	if apiCIDR == "" {
		ips := controlPlaneInternalIPs(nodes)
		if len(ips) == 0 {
			return "", "", "", nil, exitErr(output.ExitError, errors.New("cannot determine the control-plane node InternalIP — pass --apiserver-cidr"))
		}
		if len(ips) > 1 {
			warns = append(warns, fmt.Sprintf("%d control-plane nodes found; using %s for --apiserver-cidr (override with --apiserver-cidr)", len(ips), ips[0]))
		}
		apiCIDR = hostCIDR(ips[0])
	}
	if hubCIDR == "" {
		hostNodes, w := corePodNodes(o.Kubeconfig, o.PlatformNamespace)
		if w != "" {
			warns = append(warns, w)
		}
		cidrs := nodePodCIDRs(nodes, hostNodes)
		if len(cidrs) == 0 {
			return "", "", "", nil, exitErr(output.ExitError, errors.New("cannot determine the hub pod CIDR — pass --hub-cidr"))
		}
		if len(cidrs) > 1 {
			warns = append(warns, fmt.Sprintf("%d pod CIDRs host Core; using %s for --hub-cidr (override with --hub-cidr)", len(cidrs), cidrs[0]))
		}
		hubCIDR = cidrs[0]
	}
	if storage == "" {
		sc, serr := defaultStorageClass(o.Kubeconfig)
		if serr != nil {
			return "", "", "", nil, serr
		}
		if sc == "" {
			warns = append(warns, "no default StorageClass found; the agent credential PVC needs one — pass --storage-class")
		}
		storage = sc
	}
	return apiCIDR, hubCIDR, storage, warns, nil
}

func hostCIDR(ip string) string {
	if strings.Contains(ip, ":") {
		return ip + "/128"
	}
	return ip + "/32"
}

func controlPlaneInternalIPs(nodes nodeList) []string {
	var ips []string
	for _, n := range nodes.Items {
		if _, ok := n.Metadata.Labels["node-role.kubernetes.io/control-plane"]; !ok {
			if _, ok := n.Metadata.Labels["node-role.kubernetes.io/master"]; !ok {
				continue
			}
		}
		for _, a := range n.Status.Addresses {
			if a.Type == "InternalIP" && a.Address != "" {
				ips = append(ips, a.Address)
				break
			}
		}
	}
	return ips
}

// corePodNodes returns the set of node names running Core pods. A failed
// lookup is a warning, not a fatal error — the caller falls back to all
// node podCIDRs.
func corePodNodes(kubeconfig, platformNS string) (map[string]bool, string) {
	out, err := runKubectl(kubeconfig, nil, "-n", platformNS, "get", "pods", "-l", "app.kubernetes.io/name=weftplane-core", "-o", "json")
	if err != nil {
		return nil, fmt.Sprintf("could not list Core pods in %s (%v); falling back to all node podCIDRs", platformNS, err)
	}
	var pods struct {
		Items []struct {
			Spec struct {
				NodeName string `json:"nodeName"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &pods); err != nil {
		return nil, fmt.Sprintf("could not parse Core pods (%v); falling back to all node podCIDRs", err)
	}
	hosts := make(map[string]bool, len(pods.Items))
	for _, p := range pods.Items {
		if p.Spec.NodeName != "" {
			hosts[p.Spec.NodeName] = true
		}
	}
	if len(hosts) == 0 {
		return nil, ""
	}
	return hosts, ""
}

func nodePodCIDRs(nodes nodeList, only map[string]bool) []string {
	var cidrs []string
	seen := map[string]bool{}
	for _, n := range nodes.Items {
		if len(only) > 0 && !only[n.Metadata.Name] {
			continue
		}
		c := n.Spec.PodCIDR
		if c == "" && len(n.Spec.PodCIDRs) > 0 {
			c = n.Spec.PodCIDRs[0]
		}
		if c != "" && !seen[c] {
			seen[c] = true
			cidrs = append(cidrs, c)
		}
	}
	return cidrs
}

func defaultStorageClass(kubeconfig string) (string, error) {
	out, err := runKubectl(kubeconfig, nil, "get", "storageclass", "-o", "json")
	if err != nil {
		return "", err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name        string            `json:"name"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return "", fmt.Errorf("parse storageclasses: %w", err)
	}
	for _, it := range list.Items {
		a := it.Metadata.Annotations
		if a["storageclass.kubernetes.io/is-default-class"] == "true" ||
			a["storageclass.beta.kubernetes.io/is-default-class"] == "true" {
			return it.Metadata.Name, nil
		}
	}
	return "", nil
}

func waitForClusterConnected(rt *Runtime, name string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	deadline := nowFunc().Add(timeout)
	for {
		cl, err := rt.Client.GetCluster(context.Background(), name)
		if err != nil {
			return PrintProblem(rt, err)
		}
		if cl.Status == "connected" {
			fmt.Fprintf(rt.Out.Out, "cluster %s connected (agent %s, last seen %s)\n", name, cl.AgentVersion, cl.LastSeenAt)
			return nil
		}
		if !nowFunc().Before(deadline) {
			return exitErr(output.ExitError, fmt.Errorf("timeout waiting for cluster %s to connect (status %s)", name, cl.Status))
		}
		fmt.Fprintf(rt.Out.ErrOut, "waiting for agent: cluster %s status=%s\n", name, cl.Status)
		sleepFunc(2 * time.Second)
	}
}
