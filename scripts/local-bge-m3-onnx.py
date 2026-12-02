"""Local demo HTTP service for the publisher's BGE-M3 ONNX artifact."""
import argparse
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

MODEL = "BAAI/bge-m3"


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("model_dir", type=Path)
    args.add_argument("--port", type=int, default=18086)
    options = args.parse_args()
    tokenizer = Tokenizer.from_file(str(options.model_dir / "tokenizer.json"))
    tokenizer.enable_truncation(max_length=512)
    tokenizer.enable_padding(pad_id=1, pad_token="<pad>")
    session_options = ort.SessionOptions()
    session_options.intra_op_num_threads = 4
    session = ort.InferenceSession(str(options.model_dir / "model.onnx"),
                                   sess_options=session_options, providers=["CPUExecutionProvider"])
    input_names = {item.name for item in session.get_inputs()}
    output_names = [item.name for item in session.get_outputs()]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/v1/embeddings":
                self.send_error(404)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 262144:
                    raise ValueError("input size")
                body = json.loads(self.rfile.read(size))
                texts = body["input"]
                if (body.get("model") != MODEL or not isinstance(texts, list) or not 1 <= len(texts) <= 64
                        or not all(isinstance(value, str) and value for value in texts)):
                    raise ValueError("expected BGE-M3 and a nonempty batch of strings")
            except (ValueError, KeyError, TypeError):
                self.send_error(400)
                return
            batch = tokenizer.encode_batch(texts)
            available = {"input_ids": [row.ids for row in batch],
                         "attention_mask": [row.attention_mask for row in batch],
                         "token_type_ids": [row.type_ids for row in batch]}
            feed = {name: np.asarray(available[name], dtype=np.int64) for name in input_names}
            values = session.run(None, feed)
            embedding = next((value for name, value in zip(output_names, values, strict=True)
                              if "sentence_embedding" in name or "dense_vec" in name), None)
            if embedding is None:
                tokens = next(value for value in values if value.ndim == 3 and value.shape[-1] == 1024)
                embedding = tokens[:, 0, :]
            norms = np.linalg.norm(embedding, axis=1, keepdims=True)
            if (embedding.shape != (len(texts), 1024) or not np.isfinite(embedding).all()
                    or np.any(norms == 0)):
                self.send_error(500)
                return
            vectors = (embedding / norms).tolist()
            payload = json.dumps({"model": MODEL, "data": [
                {"index": index, "embedding": vector} for index, vector in enumerate(vectors)
            ]}, allow_nan=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with HTTPServer(("127.0.0.1", options.port), Handler) as server:
        print(f"ready {MODEL} on {options.port}; inputs={sorted(input_names)}; outputs={output_names}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
