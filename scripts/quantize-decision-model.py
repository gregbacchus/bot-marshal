#!/usr/bin/env python3
"""Make an 8-bit copy of an exported Laya checkpoint, and print its `files:` block.

    python3 -I scripts/quantize-decision-model.py <exported-dir> <output-dir>

<exported-dir> is what Laya's own exporter writes (model.onnx, model.onnx.data,
rl_agent_config.json, tokenizer/). The output has the same layout with the weights of every
matrix multiplication stored as 8-bit integers (ONNX Runtime's dynamic quantization), which
cuts the model's memory to about a third. Answers can shift slightly, so check the quantized
model against the original on your own mail before relying on it (docs/configuration/
decision-models.md shows how).

Needs `onnx` and `onnxruntime` (pip install onnx onnxruntime). Prints the SHA-256 of every
output file in the shape `decision.models.<name>.files` takes.
"""

import hashlib
import os
import shutil
import sys

COPIED = ["rl_agent_config.json", "tokenizer/tokenizer.json", "tokenizer/tokenizer_config.json"]


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    source, out = (os.path.abspath(p) for p in sys.argv[1:])
    if os.path.exists(os.path.join(out, "model.onnx")):
        sys.exit(f"{out}/model.onnx already exists; choose an empty output directory")
    for name in ["model.onnx"] + COPIED:
        if not os.path.isfile(os.path.join(source, name)):
            sys.exit(f"{source} has no {name}; is it a Laya ONNX export?")

    from onnxruntime.quantization import QuantType, quantize_dynamic

    os.makedirs(os.path.join(out, "tokenizer"), exist_ok=True)
    # The sidecar is named after the output file (model.onnx.data), which is the layout the
    # loader expects.
    quantize_dynamic(
        os.path.join(source, "model.onnx"),
        os.path.join(out, "model.onnx"),
        weight_type=QuantType.QInt8,
        use_external_data_format=True,
    )
    for name in COPIED:
        shutil.copyfile(os.path.join(source, name), os.path.join(out, name))

    files = sorted(
        os.path.relpath(os.path.join(root, f), out).replace(os.sep, "/")
        for root, _, names in os.walk(out)
        for f in names
    )
    print("files:")
    for name in files:
        print(f"  {name}: {sha256(os.path.join(out, name))}")


if __name__ == "__main__":
    main()
