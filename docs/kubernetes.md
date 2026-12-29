# Kubernetes

marshal runs in a cluster as one Deployment that agent pods use as their proxy. This page covers
what that needs: an image, a CA, configuration, listeners a pod can reach, network policy that
makes the proxy unavoidable, and, if you want one, a decision model beside it.
[examples/kubernetes/](../examples/kubernetes/) is a working starting point.

## Images

`ghcr.io/gregbacchus/marshal:<version>` is marshal on a distroless Debian 13 base (uid 65532, no
shell), for `linux/amd64`. Its entrypoint is `/marshal`, so a pod's `args` start at `--config`. It
has no ONNX Runtime, so it cannot run an
[embedded decision model](configuration/decision-models.md), though the HTTP decision backend
works. For a decision model in the cluster, run [d3-lite beside marshal](#d3-lite-beside-marshal).

## What the cluster needs

* **A CNI that enforces NetworkPolicy.** Without it, `HTTPS_PROXY` is a request an agent can
  ignore. See [Containment](#containment).
* **A ReadWriteOnce volume, only for interactive OAuth2.** `state_dir` holds refresh tokens from
  [`marshal secrets oauth login`](cli.md#marshal-secrets-oauth-login-name---open---timeout-duration).
  With no such grants, drop the volume and `state_dir`.
* **No privileges.** marshal runs as uid 65532 with a read-only root filesystem, no capabilities
  and the runtime's default seccomp profile.

## Setting it up

The example lives in a namespace of your choosing. In Nushell, from `examples/kubernetes/`:

```nu
kubectl create namespace bot-marshal

# The CA marshal signs intercepted connections with. Make it once, on your own machine.
# `ca init` resolves these paths against the current directory, not the config file.
mkdir ca
"tls:\n  ca_cert: ca/ca.crt\n  ca_key: ca/ca.key\nprofile:\n  default_action: deny\n" | save ca/ca-init.yaml
marshal --config ca/ca-init.yaml ca init

# The key goes to marshal alone; agents get the certificate.
kubectl -n bot-marshal create secret generic marshal-ca --from-file=ca.crt=ca/ca.crt --from-file=ca.key=ca/ca.key
kubectl -n bot-marshal create configmap marshal-ca-cert --from-file=ca.crt=ca/ca.crt

# Keys marshal reads from its environment. Add the credentials your profiles inject here too.
let management_key = (random chars --length 40)
kubectl -n bot-marshal create secret generic marshal-env $"--from-literal=MARSHAL_MANAGEMENT_KEY=($management_key)"

kubectl -n bot-marshal apply -k .
```

Keep `ca/ca.key` somewhere safe, or delete it once the Secret exists: whoever holds it can
impersonate every site your agents reach.

`kustomization.yaml` turns `config.yaml` and `profiles/` into ConfigMaps with content-hashed
names, so changing either rolls the Deployment.
[`POST /v1/reload`](operations.md#the-management-api) is the alternative, but only on a ConfigMap
mounted as a directory, since a `subPath` mount never sees updates. Bundles and transforms go in
ConfigMaps of their own, mounted beside `profiles/`.

## Listeners in a pod

| listener | in the example | why |
|---|---|---|
| `listeners.explicit` | `0.0.0.0:8081`, one port per agent | agent pods connect to it; `listener_port` tells agents apart |
| `listeners.management` | `0.0.0.0:9092` | the kubelet's probes reach `/v1/healthz`; reload needs the key |
| `listeners.imap` | not used | loopback only: see [Mail](#mail) |

**Identity.** Pod IPs change, so `source_ip` suits a Deployment poorly, and `peer_cred` and `run`
only apply within one machine's processes. The example gives each agent its own port and uses
[`listener_port`](configuration/identity.md#listener_port). On its own that is
client-cooperative, but a NetworkPolicy that lets each agent's pods reach only their own port
makes it enforced.

## Containment

[marshal.yaml](../examples/kubernetes/marshal.yaml) carries two policies:

* `agent-egress`: pods labelled `bot-marshal/agent` may reach marshal's pods and cluster DNS,
  nothing else.
* `marshal-ingress`: only pods labelled `bot-marshal/agent: agent` reach port 8081. Add a port,
  a `listener_port` entry and a rule like it per agent. No rule admits the management port, so
  only the kubelet's probes reach it. They got through k3s's policy controller; check that your
  CNI lets probes through too.

Cluster DNS is still a way out: an agent can encode data in names it asks CoreDNS to resolve. To
close it, drop the DNS rule and give agents the proxy's Service IP in `HTTPS_PROXY` instead of
its name.

Agents reach public addresses only through marshal: `upstream.allow_private: false` stops them
using marshal to reach cluster-internal services.

## Volumes and permissions

The pod runs with `fsGroup: 65532` so uid 65532 can write the volume and read the Secrets. Two
details matter:

* **`fsGroupChangePolicy: OnRootMismatch`.** The default, `Always`, re-applies group
  permissions to every file on each mount. marshal creates `state_dir` mode `0700` and refuses
  it once anyone else can read it, so on the next restart after `Always` turned it into `2770`,
  marshal would refuse to start any interactive OAuth2 grant.
* **`state_dir` is a subdirectory of the volume** (`/var/lib/bot-marshal/state`), so marshal
  creates it with its own mode. The volume's root is group-writable by design.

The CA Secret is mounted with `defaultMode: 0440`, readable by the group `fsGroup` gives the
files.

## The decision model

### d3-lite beside marshal

d3-lite, a System One decision model, runs in llama.cpp's server, as a second container in
marshal's pod.
`ghcr.io/gregbacchus/marshal-llama-d3-lite` is that server with the model inside, built from
[examples/docker/Dockerfile.d3-lite](../examples/docker/Dockerfile.d3-lite), so nothing is
downloaded at startup. It is not part of marshal's releases: it is published when that file or
[its workflow](../.github/workflows/d3-lite-image.yml) changes, tagged `latest` and
`sha-<commit>`. It listens on `127.0.0.1:11440` with no
authentication, so only the pod can reach it. marshal 0.16.0 and earlier get a 404 from llama.cpp's
server, so use a later release.

```yaml
      containers:
        - name: llama-server
          image: ghcr.io/gregbacchus/marshal-llama-d3-lite:sha-<commit>
          # exec, not httpGet: the kubelet cannot reach a server that listens on loopback.
          startupProbe:
            exec: { command: ["curl", "-sf", "http://127.0.0.1:11440/health"] }
            periodSeconds: 5
            failureThreshold: 60
          livenessProbe:
            exec: { command: ["curl", "-sf", "http://127.0.0.1:11440/health"] }
            periodSeconds: 10
            timeoutSeconds: 5
            failureThreshold: 3
          resources:
            requests: { cpu: 500m, memory: 2560Mi }
            limits: { cpu: "4", memory: 3Gi }
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
```

A pod is unready while any of its containers is, so with this one restarting, a Service stops
sending agents to marshal too. Set `publishNotReadyAddresses: true` on marshal's Service to keep
them connected; decisions that need the model then fail as configured until it is back.

Point marshal at it with the `system_one` dialect, in a judge layer
([Judge dialects](configuration/decision-apis.md#judge-dialects)) or a mail classifier
([Mail](configuration/mail.md)). This judge fragment goes in a profile:

```yaml
default_action: deny
policy:
  - layer: judge
    provider:
      dialect: system_one
      base_url: http://127.0.0.1:11440
      model: d3-lite
      min_confidence: 0.9
    scope: [{ host: "*.org", methods: ["GET", "HEAD"] }]
    prompt: "Allow only GET and HEAD requests to the official domain of a well-known software project, standards body or package registry. Deny everything else, including any host you do not recognise."
    timeout: 30s
    on_error: deny
    on_timeout: deny
```

Do not let the judge be the only protection: in testing, a `min_confidence` high enough to refuse
every risky request also refused about half of the harmless reads, or more. For mail, measure it
on your own messages with `scripts/decision-eval.py` first, and give the classifier a `timeout`
well above its 10 s default. The server answers one request at a time.

On a GitHub runner with 4 CPUs, the server used 2.36 GB after twenty judge requests and twenty
4000-character mail chunks, about half of it the model file in the page cache. The slowest mail
chunk took 9.9 s.

## Mail

The IMAP listener speaks without TLS, so marshal accepts only a loopback address for it. An agent
that reads mail through marshal therefore runs in marshal's pod, as a second container, and
connects to `127.0.0.1`.

That costs containment. A NetworkPolicy applies to a whole pod, so it cannot stop the agent
container reaching the internet directly while marshal, in the same pod, can. Inside one pod, only
packet rules that match on the sending user can tell the two apart (an init container with
`NET_ADMIN` that lets uid 65532 out and nothing else, as service meshes do). That is not
packaged here; until it is, run the mail agent as a different uid from marshal and keep its
credentials out of the pod's environment.

## Checked so far

On k3s 1.36.8, from an earlier version of this page's manifests:

* `example.com` was refused by the profile, and `api.github.com` allowed by it (the test cluster
  had no route to the internet, so no reply came back);
* the agent could not reach a CoreDNS port other than 53, nor marshal's management port, while an
  unlabelled pod could reach the first and not marshal's agent port;
* `fsGroupChangePolicy: Always` turned a `0700` `state_dir` into `2770` on restart, and
  `OnRootMismatch` left it alone.

The [d3-lite image](../.github/workflows/d3-lite-image.yml) workflow asks that image's server two
questions: an email with a password must score above 0.7 that it holds a credential, and one about
lunch below 0.3. That is a check that the model works, not a measure of its accuracy.
