# ADR 0049: Releases publish no image that carries ONNX Runtime or a decision model

* **Status:** Proposed
* **Date:** 2026-12-28
* **Supersedes:** [ADR-0047](0047-embedded-decision-models-load-a-pinned-checkpoint-on-a-runtime-library.md),
  only its note that releases publish images with a model

## Context

[ADR-0047](0047-embedded-decision-models-load-a-pinned-checkpoint-on-a-runtime-library.md) records
that releases also publish marshal with ONNX Runtime, the same with 8-bit Laya, and the model
alone. Building them exports and quantizes a large model on every release, whether or not anything
about the model changed.

The model wanted for both the mail filter and the HTTP judge is now d3-lite, which marshal cannot
run in its own process. It runs in llama.cpp's server, in an image of its own that is built only
when its own files change.

## Decision

Releases publish marshal alone. `Dockerfile.decision` and the workflow that built and tested it are
removed. The embedded decision model, its configuration and `MARSHAL_DECISION_MODELS`
([ADR-0048](0048-images-that-carry-a-model-enable-it-without-config.md)) stay in marshal.

## Alternatives considered

**Keep the images, built only when their files change.** They hold marshal itself, so they would
fall behind each release.

**Remove the embedded model too.** It still works outside a container, and nothing asked for it to
go.

## Consequences

Running the embedded model in a container means building an image with ONNX Runtime and the model.

The tags `ort` and `laya-q8` stop moving. Images already published stay pullable, and anything on
those tags keeps running the last release that built them without being told.

Releases no longer attach `laya-q8.yaml`, the model's digests.

No CI job runs the embedded model with Laya's real weights any more.
