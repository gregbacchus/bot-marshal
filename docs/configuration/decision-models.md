# Embedded decision models

marshal can run a [System One](decision-apis.md) decision model itself, in its own process,
instead of calling a model server. The mail filter uses it to decide which messages an agent may
read, and marshal can serve it at `/v1/systemone` to other programs on the machine and to agents
through the proxy. A decision never leaves the machine, and there is no Ollama or other server to
keep running beside marshal.

The model is [Laya](https://huggingface.co/convaiinnovations/laya), an Apache-2.0 encoder
(ModernBERT-large, 421M parameters) with a decision head that answers yes/no, choice and score
questions in one forward pass. marshal runs it on [ONNX Runtime](https://onnxruntime.ai/),
through Laya's own Rust port. The design is recorded in
[ADR-0047](../adr/0047-embedded-decision-models-load-a-pinned-checkpoint-on-a-runtime-library.md).

## Before you rely on it

Laya is not trained for sensitive mail. Its authors report near-chance zero-shot accuracy on
their own typed-decisions benchmark (0.362), and 0.766 after fine-tuning on that task. Nobody has
published a measurement of any small model on password resets, sign-in codes or identity
documents. Treat the model as a second layer behind marshal's deterministic rules, keep the low
default threshold, and measure it on your own mail before trusting it (see
[Measuring it](#measuring-it)). Everything that goes wrong still withholds the message.

## In the `-laya-q8` image

`ghcr.io/gregbacchus/marshal:<version>-laya-q8` needs no `decision:` block. The model is loaded
as `laya-q8`, and agents reach it at `https://systemone.marshal.internal/v1/systemone`. As for
any other host, their profile has to allow it:

```yaml
profile:
  default_action: deny
  policy:
    - layer: allowlist
      allow: { domains: [systemone.marshal.internal] }
      on_match: allow
      on_miss: pass
```

Write only what you want to change:

```yaml
decision:
  runtime:
    threads: 2
  models:
    laya-q8:
      concurrency: 2
```

* A `laya-q8` entry with neither `dir` nor `files` takes both from the image.
* If `models` names only other models, the bundled one is not loaded. Add `laya-q8: {}` to have
  both. An existing config that lists the image's model under another name therefore still loads
  it once.
* Writing `serve` replaces the default, so keep `proxy_hosts` in it if agents should still reach
  the model. `serve: null` serves nothing.
* To turn the bundled model off, run the container with `MARSHAL_DECISION_MODELS` set empty.

The variable names a file of `decision.models` entries, and the image points it at
`/opt/bot-marshal/models/laya-q8.yaml`
([ADR-0048](../adr/0048-images-that-carry-a-model-enable-it-without-config.md)). The rest of
this page is for running a model anywhere else.

## Getting the model

The quickest way is an image that already has it: `ghcr.io/gregbacchus/marshal:<version>-laya-q8`
carries ONNX Runtime and the 8-bit model, and `marshal-model-laya-q8:<version>` the model alone.
[Kubernetes](../kubernetes.md#images) lists them and shows where their digests are.

Otherwise, export it yourself. Laya is published as PyTorch weights. You export it to ONNX once,
with Laya's own exporter, and optionally make an 8-bit copy. Python is needed for this step only;
marshal itself runs no Python. In Nushell:

```nu
# Laya's repository at the commit marshal was built against, with its exporter's dependencies.
git clone https://github.com/NandhaKishorM/laya ~/src/laya
git -C ~/src/laya checkout 94d7f2cbfff46b796ca8bd487179f02a952cd4dd
python3 -m venv ~/src/laya/.venv
let py = ($env.HOME | path join src laya .venv bin python)
# The toolchain Laya's own CI exports with, and CPU-only torch.
^$py -m pip install "torch==2.14.0" --index-url https://download.pytorch.org/whl/cpu
^$py -m pip install -r ~/src/laya/laya-rust/tools/requirements-regen.txt

# The English checkpoint, from the commit Laya's authors reviewed.
^$py -c "from huggingface_hub import snapshot_download as d; d('convaiinnovations/laya', revision='55cf4c4ebb4ebe31b2550e8bdf3bd21b99753851', local_dir='laya-english', allow_patterns=['rl_agent_config.json', 'model.safetensors', 'tokenizer/*', 'encoder/*'])"

# Export to ONNX, checking the export against PyTorch (a few minutes on a CPU).
^$py ~/src/laya/laya-rust/tools/export_onnx.py laya-english --out laya-onnx --verify

# Optional: the 8-bit copy, about a third of the memory. Prints the `files:` block below.
^$py scripts/quantize-decision-model.py laya-onnx/laya-english ~/.local/share/bot-marshal/laya-q8
```

Without the 8-bit step, list the full-precision export's files the same way:

```nu
cd laya-onnx/laya-english
glob **/* --no-dir | each {|f| $"  ($f | path relative-to (pwd)): (open --raw $f | hash sha256)" } | str join "\n"
```

## Configuration

```yaml
decision:
  runtime:
    library: /opt/onnxruntime/lib/libonnxruntime.so   # or set ORT_DYLIB_PATH
    device: auto
  models:
    laya:
      dir: ~/.local/share/bot-marshal/laya-q8
      files:
        model.onnx: 8d82cafa...
        model.onnx.data: 2635d312...
        rl_agent_config.json: 766e2d79...
        tokenizer/tokenizer.json: 67c3d633...
        tokenizer/tokenizer_config.json: 81906e3b...
```

| key | default | |
|---|---|---|
| `runtime.library` | `ORT_DYLIB_PATH`, else `libonnxruntime.so` / `.dylib` / `onnxruntime.dll` on the library path | the ONNX Runtime shared library. Relative to the config file. |
| `runtime.device` | `auto` | `auto`, `cpu`, `cuda`, `coreml`, `directml`, `qnn` or `openvino` |
| `runtime.threads` | ONNX Runtime's choice (one per core) | threads one inference may use |
| `models.<name>.dir` | required (bundled models excepted) | the checkpoint directory. Relative to the config file; `~/` expands. |
| `models.<name>.files` | required (bundled models excepted) | every file the model reads, with its SHA-256. Must include `model.onnx`. |
| `models.<name>.download` | none | fetch missing files (below) |
| `models.<name>.timeout` | `30s` | one answer, including waiting for a free slot |
| `models.<name>.concurrency` | `1` | answers computed at once; each holds its own activations |
| `models.<name>.max_state_chars` | `65536` | a longer state is refused, not cut |

`runtime` is shared by every model, because ONNX Runtime allows one environment per process.
Models load once, at startup. A [reload](../operations.md) keeps them; a change under
`decision.models` or `decision.runtime` takes a restart.

### Checked files

Every file is hashed against `files` each time marshal starts, and a missing or mismatched file
stops marshal from starting. A file not listed is never read. Symlinks are refused, so the bytes
checked are the bytes loaded, and the loader checks the digests a second time as it opens each
file.

### Downloading

`download` fetches files that are missing from `dir`, from one commit of a Hugging Face
repository. It never replaces a file that is already there: a mismatch is yours to look at.

```yaml
      download:
        repo: you/laya-q8          # owner/name
        revision: 0123456789abcdef0123456789abcdef01234567   # a full commit hash
        subfolder: null
        token_env: HF_TOKEN        # for a private repository
```

The revision must be a 40-character commit hash; branch and tag names move. Each file is written
under a temporary name and renamed into place only after its digest matches. A bearer token, if
set, is sent only to the repository's own host, never across a redirect to a storage host.

Laya's authors have not published an ONNX export, so to use `download` for the model itself,
push your export to a repository of your own and pin its commit.

## Choosing the device

ONNX Runtime is loaded from a shared library when marshal starts; nothing is linked or downloaded
at build time. Which devices exist depends on the build of ONNX Runtime you point marshal at:

| device | ONNX Runtime build |
|---|---|
| `cpu` | any |
| `cuda` | the GPU build, with CUDA and cuDNN installed |
| `coreml` | the macOS build (Apple GPU and Neural Engine) |
| `directml` | the Windows DirectML build |
| `qnn` | Qualcomm's QNN build (Snapdragon NPU) |
| `openvino` | Intel's OpenVINO build (Intel CPU, GPU and NPU) |

`auto` takes the first of `cuda`, `coreml`, `directml`, `qnn` and `openvino` that the library
offers, and the CPU otherwise. A named device the library does not offer stops marshal from
starting rather than quietly running on the CPU. The startup log names the library, the device
chosen and the devices offered. marshal is tested against the CPU build of ONNX Runtime 1.32;
the accelerated builds are untested.

## Memory and speed

Measured with ONNX Runtime 1.32 on a 4-core 2.1 GHz Xeon, CPU only, one 512-token window, using a
stand-in encoder with Laya's layer sizes and random weights (421M parameters), not the real
export. Real weights take the same memory; real speed varies with the CPU.

| | peak memory, 1 question | 3 questions at once | one pass |
|---|---|---|---|
| full precision | 1.59 GB | 1.85 GB | 1.6 s |
| 8-bit | 0.54 GB | 0.81 GB | 0.27 s |

Each extra unit of `concurrency` adds roughly the difference between the two columns.

The 8-bit copy keeps its weights to 7 bits. With all 8, x86 CPUs without the VNNI instructions
(older Intel, and AMD before Zen 4) saturate the arithmetic and every answer comes out near even
odds. On GitHub's runners, with the real export, 8-bit weights answered at about 0.5 on an AMD
EPYC 7763 and correctly on CPUs with VNNI; 7-bit weights answered correctly on both. A copy made
with an older version of `scripts/quantize-decision-model.py` should be made again.

On those runners the full-precision export gave the same answers as Laya's own Python to four
decimal places. The 7-bit copy moved them a little: a message with a password scored 0.88 to 0.97
that it held a credential (0.997 at full precision), and messages without one stayed under 0.03.

## Using it for mail

Name the model in an IMAP account's classifier:

```yaml
listeners:
  imap:
    accounts:
      personal:
        filter:
          classifier:
            dialect: embedded
            model: laya
            threshold: 0.25
```

The classifier sends the model exactly what it would send a remote decision service and holds the
answer to the same checks, so an embedded model fails closed the same way: an error, a timeout,
or an answer that is missing or out of range withholds the message. A long message is read in
overlapping windows, and a category's probability is its highest over all of them. See
[Mailbox access](mail.md).

## Serving it

```yaml
decision:
  serve:
    listen: 127.0.0.1:11435          # for other programs on this machine
    api_key_env: MARSHAL_SYSTEMONE_KEY
    proxy_hosts: [systemone.marshal.internal]   # for agents, through the proxy
    models:
      laya: laya                     # the name callers use -> a model above
```

Both answer `POST /v1/systemone` and `GET /v1/models` with the same validation and the same
responses. A request is `{"model", "state", "questions"}`; the response keeps to the strict
contract: `model`, `answers` and `usage`, with each answer carrying only its type's fields.

```nu
let body = {
  model: laya
  state: {subject: "Your verification code", text: "Your code is 482913."}
  questions: {sign_in: {type: noul, instructions: "Is this a sign-in or verification code?"}}
}
http post --content-type application/json --headers {Authorization: $"Bearer ($env.MARSHAL_SYSTEMONE_KEY)"} http://127.0.0.1:11435/v1/systemone $body
```

* **`listen`** must be a loopback address: the endpoint speaks plain HTTP. With `api_key_env`
  set, callers must send `Authorization: Bearer <key>`.
* **`proxy_hosts`** are answered by marshal itself; marshal never connects onward for them, and
  anything other than the two endpoints gets a 404 from marshal. Policy decides which agents may
  reach the host, as for any other: allow it in the profiles that should have it. Agents reach it
  over HTTPS (`https://systemone.marshal.internal/v1/systemone`), with the certificate marshal
  mints, like every other intercepted host. A plain `http://` request through the proxy is not
  answered, because marshal only answers requests it intercepts.
* **`models`** maps the names callers use to the models above. Empty means each model under its
  own name. Only the mapped names are served.
* **`max_request_bytes`** caps a request body (default 256 KiB).

| status | when |
|---|---|
| 200 | answered |
| 400 | not JSON, or not a valid request |
| 401 | missing or wrong bearer token (local listener) |
| 404 | an unknown model, or another path |
| 413 | the body is larger than `max_request_bytes` |
| 422 | the state is longer than `max_state_chars` |
| 504 | the model did not answer within `timeout` |

Request bodies are never logged. The audit record for an answer through the proxy names the
outcome, never the state or the answers.

## Measuring it

`scripts/decision-eval.py` sends labelled mail to an endpoint and prints recall, precision and
false alarms per category at a threshold. The 20 cases it ships with are a made-up smoke test;
add real examples from your own mail, kept out of the repository, before choosing a model or a
threshold.

```nu
python3 -I scripts/decision-eval.py http://127.0.0.1:11435 laya --token-env MARSHAL_SYSTEMONE_KEY
python3 -I scripts/decision-eval.py http://127.0.0.1:11435 laya my-cases.jsonl --threshold 0.15 --token-env MARSHAL_SYSTEMONE_KEY
```

Run it against the full-precision and the 8-bit export to see what the 8-bit copy costs you.
