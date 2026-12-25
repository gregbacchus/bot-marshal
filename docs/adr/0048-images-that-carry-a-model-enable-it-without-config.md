# ADR 0048: An image that carries a decision model enables it without config

* **Status:** Proposed
* **Date:** 2026-12-25
* **Supersedes:** [ADR-0047](0047-embedded-decision-models-load-a-pinned-checkpoint-on-a-runtime-library.md),
  only its requirement that the configuration name a baked-in model's digests

## Context

The `-laya-q8` image carries ONNX Runtime and an 8-bit Laya model, and did nothing with them
until the config repeated five SHA-256 digests copied out of that same image, again on every
upgrade. Choosing that image already says the model is wanted.

## Decision

1. An image that carries a model sets `MARSHAL_DECISION_MODELS` to a manifest of
   `decision.models` entries. marshal merges it when it loads a config. Unset or empty, a config
   means exactly what it says. There is no fixed path that marshal probes.
2. The bundled models apply when the config lists no model, or lists one under a bundled name;
   that entry's `dir` and `files` come from the manifest when both are left out. A config that
   names only other models gets nothing added, so the same files are not loaded twice.
3. Where they apply and `decision.serve` is not written, marshal offers them to agents at
   `systemone.marshal.internal` through the proxy. No plain-HTTP port is opened.
4. Policy is unchanged. An agent reaches that host only if its profile allows it.
5. Every file is still hashed at startup and must match.

## Alternatives considered

**Keep pasting digests.** The config then records exactly which weights run, at the price of the
model not working until someone copies them, and breaking on each upgrade.

**Probe a fixed path.** No variable to set, but any host with a file there would change what its
config means.

**Load the model and serve nothing.** Nothing but the mail filter could use it, so it would cost
its memory for nothing in most deployments.

## Consequences

For a bundled model the digests now come from the image that holds the files. The check catches
damage and a model swapped at a mounted `dir`, not a bad image: whoever can write the image can
write both. Pin the image by digest.

The `-laya-q8` image now spends the model's memory (0.4 to 0.8 GiB) and load time even where
nothing asks it anything. Setting the variable empty turns that off.

A profile with `default_action: allow` now reaches the model without naming the host.

`config check` on a machine without the variable rejects a config that relies on it.
