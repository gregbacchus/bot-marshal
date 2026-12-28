# Kubernetes

marshal runs in a cluster as one Deployment that agent pods use as their proxy. This page covers
what that needs: an image, a CA, configuration, listeners a pod can reach, network policy that
makes the proxy unavoidable, and, for the embedded decision model, the model files and ONNX
Runtime. [examples/kubernetes/](../examples/kubernetes/) is a working starting point.

## Images

The plain image cannot run the embedded decision model: marshal loads ONNX Runtime at run time,
and the model is a separate set of files. Three more images carry them.

| image | contains | use |
|---|---|---|
| `ghcr.io/gregbacchus/marshal:<version>` | marshal | no embedded model; the HTTP decision backend still works |
| `ghcr.io/gregbacchus/marshal:<version>-ort` | marshal, ONNX Runtime 1.32 (CPU) | a model you supply, for example from an image volume |
| `ghcr.io/gregbacchus/marshal:<version>-laya-q8` | marshal, ONNX Runtime, Laya's English checkpoint quantized to 8 bits | the simplest route |
| `ghcr.io/gregbacchus/marshal-model-laya-q8:<version>` | the model files alone | an [image volume](#image-volume) beside the `-ort` image |

All are built from [examples/docker/Dockerfile.decision](../examples/docker/Dockerfile.decision)
on the same distroless base as the plain image (uid 65532, no shell), for `linux/amd64`. Their entrypoint
is `/marshal`, so a pod's `args` start at `--config`, and the `-ort` and `-laya-q8` images set
`ORT_DYLIB_PATH`. ONNX Runtime here is the CPU build; a GPU needs a CUDA build of
ONNX Runtime and is not packaged.

The build pins everything it fetches: the ONNX Runtime wheel by SHA-256, Laya's exporter by git
commit, the checkpoint by Hugging Face commit with each weight file checked against the SHA-256
that commit records, and the export toolchain to the versions Laya's own CI uses. The export is
checked against PyTorch before it is quantized.

These images are published from the first release that includes this page. To build one
yourself, from the repository root:

```nu
docker build -f examples/docker/Dockerfile.decision -t marshal:laya-q8 .
docker build -f examples/docker/Dockerfile.decision --target runtime -t marshal:ort .
```

### The model's digests

The `-laya-q8` image needs none in the configuration: it
[enables its model itself](configuration/decision-models.md#in-the--laya-q8-image), and still
hashes every file at startup.

With the `-ort` image you supply the model, and `decision.models.<name>.files` has to carry its
digests. For the published model, each release attaches them as `laya-q8.yaml`, ready to paste:

```nu
gh release download v<version> --repo gregbacchus/bot-marshal --pattern laya-q8.yaml
```

```yaml
laya-q8:
  dir: /opt/bot-marshal/models/laya-q8
  files:
    model.onnx: <sha256>
    model.onnx.data: <sha256>
    ...
```

Pin the image by version (or digest). With pasted digests, copy them from that same version: a
floating tag that moves to a new export stops marshal at startup until they are updated.

## What the cluster needs

* **A CNI that enforces NetworkPolicy.** Without it, `HTTPS_PROXY` is a request an agent can
  ignore. See [Containment](#containment).
* **A ReadWriteOnce volume, only for interactive OAuth2.** `state_dir` holds refresh tokens from
  [`marshal secrets oauth login`](cli.md#marshal-secrets-oauth-login-name---open---timeout-duration).
  With no such grants, drop the volume and `state_dir`.
* **Kubernetes 1.36 or later for an image volume.** Image volumes are stable and on by default
  from 1.36; older releases may need the `ImageVolume` feature gate. The container runtime has to
  support them too. The baked `-laya-q8` image needs
  nothing special.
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
let decision_key = (random chars --length 40)
kubectl -n bot-marshal create secret generic marshal-env $"--from-literal=MARSHAL_MANAGEMENT_KEY=($management_key)" $"--from-literal=MARSHAL_DECISION_KEY=($decision_key)"

kubectl -n bot-marshal apply -k .
```

Keep `ca/ca.key` somewhere safe, or delete it once the Secret exists: whoever holds it can
impersonate every site your agents reach.

`kustomization.yaml` turns `config.yaml` and `profiles/` into ConfigMaps with content-hashed
names, so changing either rolls the Deployment. Changes under `decision` need a restart anyway;
for the rest, [`POST /v1/reload`](operations.md#the-management-api) is the alternative, but only
on a ConfigMap mounted as a directory, since a `subPath` mount never sees updates. Bundles and
transforms go in ConfigMaps of their own, mounted beside `profiles/`.

## Listeners in a pod

| listener | in the example | why |
|---|---|---|
| `listeners.explicit` | `0.0.0.0:8081`, one port per agent | agent pods connect to it; `listener_port` tells agents apart |
| `listeners.management` | `0.0.0.0:9092` | the kubelet's probes reach `/v1/healthz`; reload needs the key |
| `decision.serve.listen` | `127.0.0.1:8090` | plain HTTP, so loopback only: containers in marshal's pod |
| `decision.serve.proxy_hosts` | `systemone.marshal.internal` | every other pod, over HTTPS through the proxy |
| `listeners.imap` | not used | loopback only: see [Mail](#mail) |

**Identity.** Pod IPs change, so `source_ip` suits a Deployment poorly, and `peer_cred` and `run`
only apply within one machine's processes. The example gives each agent its own port and uses
[`listener_port`](configuration/identity.md#listener_port). On its own that is
client-cooperative, but a NetworkPolicy that lets each agent's pods reach only their own port
makes it enforced.

**The decision model** is reached from other pods as `https://systemone.marshal.internal/v1/systemone`
through the proxy, by any profile that allows that host. The agent trusts marshal's CA, as it
does for every intercepted host. Plain HTTP through the proxy is refused, because marshal only
answers on connections it intercepts. See [Serving it](configuration/decision-models.md#serving-it).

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

## The model in the pod

Three ways to get the files there:

1. **Baked**: the `-laya-q8` image. Nothing else to mount or configure.
2. **Image volume**: the `-ort` image, with the model image mounted read-only. The model can then
   change without changing marshal, and the other way round.
3. **Downloaded**: the `-ort` image, a writable volume, and `download` pointing at a Hugging Face
   repository of your own that holds your export at a pinned commit. marshal fetches missing
   files at startup and checks each one. The pod then needs egress to Hugging Face; put the
   token, if any, in `marshal-env`. See [Downloading](configuration/decision-models.md#downloading).

### Image volume

```yaml
      containers:
        - name: marshal
          image: ghcr.io/gregbacchus/marshal:<version>-ort
          volumeMounts:
            - { name: model, mountPath: /opt/bot-marshal/models/laya-q8, readOnly: true }
      volumes:
        - name: model
          image:
            reference: ghcr.io/gregbacchus/marshal-model-laya-q8:<version>
            pullPolicy: IfNotPresent
```

The model image holds `laya-q8.yaml` at its root, beside the files; marshal never reads a file
its configuration does not list. Add its entry under `decision.models`, and `decision.serve` if
agents should reach it: the `-ort` image enables neither by itself.

### d3-lite beside marshal

marshal's embedded models are Laya checkpoints only. d3-lite, another System One decision model,
runs in llama.cpp's server instead, as a second container in marshal's pod.
`ghcr.io/gregbacchus/marshal-llama-d3-lite` is that server with the model inside, built from
[examples/docker/Dockerfile.d3-lite](../examples/docker/Dockerfile.d3-lite), so nothing is
downloaded at startup. It is not part of marshal's releases: it is published when that file or
[its workflow](../.github/workflows/d3-lite-image.yml) changes, tagged `latest` and
`sha-<commit>`. It listens on `127.0.0.1:11440` with no
authentication, so only the pod can reach it.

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
every risky request also refused about half of the harmless reads, or more. For mail, measure it on your own messages with
`scripts/decision-eval.py` first, and give the classifier a `timeout` well above its 10 s
default. The server answers one request at a time.

On a GitHub runner with 4 CPUs, the server used 2.36 GB after twenty judge requests and twenty
4000-character mail chunks, about half of it the model file in the page cache. The slowest mail
chunk took 9.9 s.

### Startup, threads and memory

marshal hashes every model file and loads the model before any listener opens, so give the pod a
`startupProbe` with room for that (the example allows five minutes).

ONNX Runtime sizes its thread pool from the cores it can see, not from the pod's CPU limit. Set
`decision.runtime.threads` to the limit, or the pod spends its quota on threads waiting for CPU.

With the real weights, the `-laya-q8` image (525 MB) used 424 MiB after answering two requests of
two questions each, each in about a third of a second on a GitHub runner. Stand-in weights of
Laya's size took 0.54 GB for one question and 0.81 GB for three in one request (see
[Memory and speed](configuration/decision-models.md#memory-and-speed)).
The example requests 1 GiB and limits the pod to 2 GiB, which leaves room for marshal itself.
Raise both with `decision.models.<name>.concurrency`, since each answer computed at once holds its
own working memory.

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

On k3s 1.36.8 with a stand-in model of Laya's layout, from this page's manifests, with the model listed in the configuration:

* the agent pod's request to `systemone.marshal.internal` through the proxy was answered by the
  model, as identity `agent`;
* `example.com` was refused by the profile, and `api.github.com` allowed by it (the test cluster
  had no route to the internet, so no reply came back);
* the agent could not reach a CoreDNS port other than 53, nor marshal's management port, while an
  unlabelled pod could reach the first and not marshal's agent port;
* the model loaded the same way from an image volume, with the `-ort` image;
* `fsGroupChangePolicy: Always` turned a `0700` `state_dir` into `2770` on restart, and
  `OnRootMismatch` left it alone.

The [Decision image](../.github/workflows/decision-image.yml) workflow builds the `-laya-q8` image
with the real checkpoint and asks it two requests, directly and through the proxy: an email with a
password must score above 0.7 that it holds a credential, and one about lunch below 0.3. That is a
check that the model works, not a measure of its accuracy; measure it on your own mail with
`scripts/decision-eval.py` before relying on it.

The [d3-lite image](../.github/workflows/d3-lite-image.yml) workflow asks that image's server the same two
questions.

The 8-bit model needs a CPU it computes correctly on: see
[Memory and speed](configuration/decision-models.md#memory-and-speed) for why its weights use 7
bits.
