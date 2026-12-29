# ADR 0047: Embedded decision models load a pinned, hashed checkpoint on an ONNX Runtime library named at startup

* **Status:** Partially superseded by [ADR-0048](0048-images-that-carry-a-model-enable-it-without-config.md) (a baked-in model no longer needs its digests in config) and [ADR-0049](0049-releases-publish-no-image-with-an-embedded-model.md) (releases no longer publish images with a model)
* **Date:** 2026-12-24

## Context

ADR-0046 sends mail to a System One decision service to decide what an agent may read. Running
that service beside marshal (Ollama and a model) is one more process to install, keep up and
secure, and a loopback socket through which every mail body passes. The goal is a model inside
marshal's own process, small enough for an ordinary machine, that answers the same yes/no
questions, uses a GPU or NPU when there is one, and can also answer other local programs and
agents.

Measured facts that shaped the choice (December 2026):

* **Model.** Of the open System One models, only Laya (Apache-2.0, ModernBERT-large encoder plus a
  decision head, 421M parameters) runs on a CPU and answers yes/no as a probability, which the
  mail filter's configurable questions need. Kev-0.8B is more accurate zero-shot but builds on
  Qwen3.5 and is served only through Python or MLX. GLiNER2.5-Decide scored chance-level AUROC
  on a safety-judge benchmark. Laya zero-shot is near chance on its authors' typed-decisions
  benchmark (0.362) and reached 0.766 fine-tuned; no small model has been measured on
  sensitive-mail detection.
* **Runtime.** With a stand-in encoder of Laya's size on a 4-core Xeon, one 512-token window:
  candle (pure Rust) peaked at 1.75 GB and took 4.0 s; ONNX Runtime took 1.59 GB and 1.6 s in
  full precision, and 0.54 GB and 0.27 s with 8-bit dynamic quantization. candle has no 8-bit
  path for encoders and no NPU support. ONNX Runtime reaches CUDA, CoreML, DirectML, QNN and
  OpenVINO.
* **Build.** `ort` (the Rust binding) is a release candidate. By default it downloads a prebuilt
  C++ library at build time and pulls in OpenSSL; both are outside what this workspace's build
  and `cargo-deny` audit accept.
* **Port.** Laya's authors ship a Rust port (`laya-onnx`) whose tokenization, sequence building
  and calibration are checked against outputs recorded from their Python reference. It is not on
  crates.io.

## Decision

1. **Laya, exported to ONNX, run on ONNX Runtime through `laya-onnx`.** The port is a git
   dependency pinned to one reviewed commit; `deny.toml` allows that repository and no other.
2. **ONNX Runtime is loaded from a shared library at startup** (`ort`'s `load-dynamic`), named by
   `decision.runtime.library` or `ORT_DYLIB_PATH`. The build downloads nothing and links no C++
   binary. The operator chooses the build of ONNX Runtime, and with it the hardware.
3. **Every file a model reads is named in config with its SHA-256,** checked on every start and
   again as the loader opens it. A missing or mismatched file, or a symlink, stops marshal. A file
   not listed is never read. A configured download fetches only missing files, from one
   40-character commit, into a temporary name renamed into place only after its digest matches;
   an existing file is never overwritten.
4. **The device is asked of the loaded library.** `auto` takes the first accelerator it offers and
   otherwise the CPU; a named device it lacks stops marshal. Nothing falls back silently.
5. **Inside marshal, a model is reached through the System One wire format**
   (`marshal_core::DecisionService`: request body in, response body out). The mail filter sends
   an embedded model exactly what it sends a remote service and holds the answer to the same
   checks, so it fails closed identically.
6. **A long state is read as overlapping windows, never truncated,** and a yes/no answer is its
   highest probability over them. A state past `max_state_chars` is refused.
7. **The same model can be served at `/v1/systemone`**: on a loopback port with an optional bearer
   token, and to agents at configured proxy host names, answered by a responder (ADR-0031) after
   policy allows the request, with no onward connection. Responses keep to the strict contract.
   Bodies are never logged.
8. **Models load once per process.** ONNX Runtime allows one environment per process; a reload
   keeps the loaded models.

## Alternatives considered

**candle.** Pure Rust, nothing outside the cargo audit, a stable release. Measured at three times
the memory and about fifteen times the time of 8-bit ONNX Runtime on the same CPU, with no NPU.
It loses on the two requirements (small, uses the NPU) this exists to meet.

**`ort` with its default prebuilt download.** Simplest to build, and puts an unaudited binary
fetched at build time into every build, and OpenSSL into the TLS stack the deny list keeps to
rustls.

**Porting Laya's sequence building and calibration into marshal.** Avoids a git dependency, and
re-derives hundreds of lines of tokenizer-exact behaviour without the authors' parity fixtures.

**Keeping the HTTP service only.** Already supported and kept as an option; it does not remove
the separate process.

**A fine-tuned classifier with fixed heads** (e.g. ModernBERT-base, about 150M). Probably smaller
and more accurate on the three default categories, and cannot answer the operator's own
questions, which the mail filter's config and the served endpoint both need. It remains a
candidate checkpoint for the same runtime.

## Consequences

Outside a container, the operator must install an ONNX Runtime library and export the model with
Python once; marshal cannot fetch either from a published, hash-pinned source today, because
Laya's authors have not published an ONNX export. The docs give the steps and a script for the
8-bit copy and its digests.

Releases also publish images that carry both (`examples/docker/Dockerfile.decision`): marshal with
ONNX Runtime, the same with the 8-bit Laya model, and the model alone for a Kubernetes image
volume. The build pins each download by digest or commit and checks the export against PyTorch.
The configuration still names the model's digests, copied from the image or the release, so a
baked-in model is checked at startup like any other.

`laya-onnx` enables `serde_json`'s `preserve_order` feature, and cargo unifies features across
the workspace, so every crate's JSON maps now serialise in insertion order rather than sorted.
Output that compared serialised text broke in one test, now comparing parsed JSON instead.

`laya-onnx` is unpublished, 0.1.0, and about 21,000 lines that marshal now trusts with mail.
`ort` is a release candidate whose binding was designed for ONNX Runtime 1.27; it is tested here
against 1.32 on the CPU only. The accelerated execution providers are compiled in but untested.

Model accuracy on sensitive mail is unmeasured. The 8-bit copy's effect on accuracy is
unmeasured for this task. `scripts/decision-eval.py` exists so operators can measure both on
their own mail before relying on them; rules and redaction stay separate layers.

A model is hundreds of megabytes in memory for the life of the process, plus its activations
per concurrent answer.
