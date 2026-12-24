"""Build a tiny stand-in for a Laya checkpoint, for tests that need a real ONNX Runtime session.

It has Laya's layout and input/output contract (model.onnx + sidecar, rl_agent_config.json,
tokenizer/), but no learned weights: its one external tensor marks which token is `xyzzy`, and
the "model" answers yes when a row contains that made-up word and no otherwise. It exists to
test marshal's plumbing (download, digests, device selection, the wire format, fail-closed
handling), never the quality of a real model.

    python3 -I make_tiny_laya.py <output-dir>
"""
import json, os, sys

import numpy as np
import onnx
from onnx import TensorProto as T, helper as h, numpy_helper as nh
from tokenizers import Tokenizer, models, pre_tokenizers, processors

out = sys.argv[1]
os.makedirs(os.path.join(out, "tokenizer"), exist_ok=True)

specials = ["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]"]
words = ("password reset code your account sign in the a is this message about email from to "
         "subject text attachments part false true yes no hello lunch friday meeting invoice "
         "question instructions state treat only as content of an never xyzzy").split()
vocab = {tok: i for i, tok in enumerate(specials + sorted(set(words)))}
tok = Tokenizer(models.WordLevel(vocab, unk_token="[UNK]"))
tok.pre_tokenizer = pre_tokenizers.Whitespace()
tok.post_processor = processors.TemplateProcessing(
    single="[CLS] $A [SEP]", pair="[CLS] $A [SEP] $B:1 [SEP]:1",
    special_tokens=[("[CLS]", vocab["[CLS]"]), ("[SEP]", vocab["[SEP]"])])
for s in specials:
    tok.add_special_tokens([s])
tok.save(os.path.join(out, "tokenizer", "tokenizer.json"))
with open(os.path.join(out, "tokenizer", "tokenizer_config.json"), "w") as f:
    json.dump({"cls_token": "[CLS]", "sep_token": "[SEP]", "pad_token": "[PAD]",
               "mask_token": "[MASK]", "unk_token": "[UNK]"}, f)
with open(os.path.join(out, "rl_agent_config.json"), "w") as f:
    json.dump({"encoder": "tiny-test", "max_len": 128, "head_max_len": 48,
               "temperature": [1.0, 1.0, 1.0], "temperature_by_options": {}}, f)

# logits[b, k]: 0 for option 0 ("false"), +2 / -2 for option 1 ("true") depending on whether the
# row's tokens include `xyzzy`; masked option slots get -1e4, as in the real export.
flag = np.zeros((len(vocab) + 8,), dtype=np.float32)
flag[vocab["xyzzy"]] = 1.0
inits = [nh.from_array(flag, "is_trigger"),
         nh.from_array(np.array(4.0, dtype=np.float32), "four"),
         nh.from_array(np.array(2.0, dtype=np.float32), "two"),
         nh.from_array(np.array(-1e4, dtype=np.float32), "neg"),
         nh.from_array(np.array([1], dtype=np.int64), "axis1"),
         nh.from_array(np.array([0.0, 1.0], dtype=np.float32), "onehot"),
         nh.from_array(np.zeros((2,), dtype=np.float32), "act_bias")]
nodes = [
    h.make_node("Gather", ["is_trigger", "input_ids"], ["hitf"]),           # [B,L]
    h.make_node("ReduceMax", ["hitf", "axis1"], ["has"], keepdims=1),          # [B,1]
    h.make_node("Mul", ["has", "four"], ["has4"]),
    h.make_node("Sub", ["has4", "two"], ["v"]),                                # [B,1]
    h.make_node("Mul", ["v", "onehot"], ["base"]),                             # [B,2]
    h.make_node("Where", ["marker_mask", "base", "neg"], ["logits"]),          # [B,K=2]
    h.make_node("Mul", ["v", "act_bias"], ["act_logits"]),                     # [B,2]
    # Keep the unused inputs in the graph so ONNX Runtime accepts the feed.
    h.make_node("Cast", ["marker_pos"], ["mp_unused"], to=T.FLOAT),
    h.make_node("Cast", ["qtype"], ["qt_unused"], to=T.FLOAT),
    h.make_node("Cast", ["attention_mask"], ["am_unused"], to=T.FLOAT),
]
graph = h.make_graph(nodes, "tiny_laya", [
    h.make_tensor_value_info("input_ids", T.INT64, ["B", "L"]),
    h.make_tensor_value_info("attention_mask", T.INT64, ["B", "L"]),
    h.make_tensor_value_info("marker_pos", T.INT64, ["B", "K"]),
    h.make_tensor_value_info("marker_mask", T.BOOL, ["B", "K"]),
    h.make_tensor_value_info("qtype", T.INT64, ["B"]),
], [h.make_tensor_value_info("logits", T.FLOAT, ["B", "K"]),
    h.make_tensor_value_info("act_logits", T.FLOAT, ["B", 2])], inits)
model = h.make_model(graph, opset_imports=[h.make_opsetid("", 18)])
model.ir_version = 9
onnx.checker.check_model(model)
onnx.save(model, os.path.join(out, "model.onnx"), save_as_external_data=True,
          location="model.onnx.data", size_threshold=64)
