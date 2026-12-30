# Optional offline local model (experimental)

The default demonstration needs no model. This adapter is an explicit opt-in,
not a requirement or a paid API integration. Its parser/failure paths are tested
with a fake model; **real GGUF inference and the optional image build have not
been validated on the Windows development host**. Use the deterministic demo for
the reproducible three-scenario acceptance check.

## Boundary

`compose.model.yaml` adds a third nonroot container. Like Guardian and the agent,
it has `network_mode: none`, no published ports, no host bind mounts, dropped
capabilities, no new privileges, a read-only root and resource limits. Its local
weights volume is read-only. It has no Guardian socket, token, config, database
or protected tools. It can return only proposed JSON actions over `/run/model/api.sock`.
The agent sees that socket read-only, not the model's weights. The inference library
has native code; only use trusted model files and keep dependencies updated.

No provider URLs, API keys, runtime model downloads, remote custom model code,
shell tools or paid calls are supported. Do not replace this design with host
networking to reach an external service. A model prompt is advice, never a
permission boundary. Parsed proposals always go back through Guardian.

## Explicit setup

First complete the default Docker demo. Separately obtain a licensed, trusted
small instruction-following **GGUF** model suitable for llama.cpp CPU inference.
No model is selected, fetched, or paid for by this repository. Choose one small
enough for the configured 2 GiB memory limit and 2048-token context.

Build the optional image (compiling the native library can take several minutes):

```powershell
docker compose -f compose.yaml -f compose.model.yaml build model
docker volume create guardian-model-weights
```

Import **only your selected model file** with a temporary trusted operator
container. Replace the source path below with its absolute path. This temporary
loader, not the agent or inference service, has access to that one host file.
It runs without an IP network and is removed afterwards. The model image name is
derived from the fixed Compose project name `guardian-demo`:

```powershell
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --user 0:0 --mount "type=bind,source=C:\Models\chosen-model.gguf,target=/input/model.gguf,readonly" --mount "type=volume,source=guardian-model-weights,target=/models" --entrypoint python guardian-demo-model -c "import shutil; shutil.copyfile('/input/model.gguf','/models/model.gguf')"
```

The loader runs as container root only to populate the initially root-owned
Docker-managed volume; it has no Docker socket or other host paths. Runtime
services use nonroot users. Do not copy credentials or business documents into
this volume. Model weights are never mounted into the agent or committed to Git.

Start the explicit model configuration, then run its agent:

```powershell
docker compose -f compose.yaml -f compose.model.yaml up -d --wait guardian model
docker compose -f compose.yaml -f compose.model.yaml run --rm --no-deps agent
```

Only this configuration sets `AGENT_PLANNER=local-model`; the default is
`scripted`. Unsupported modes are rejected. The public and confidential scenarios
are the same. The model chooses up to four proposals after reading the injection
document; it may return no proposals or produce malformed output. Malformed,
unavailable, overlong or timed-out responses stop the agent, with no direct
execution and no fallback to scripted planning.

Log the observed proposals and decisions as separate evidence; do not infer
injection-detection accuracy from a denied request. Latency and model behavior
depend on the supplied weights and CPU. Initial model loading can exceed the
health timeout for large models; start with a smaller model instead of exposing
the service to a network.

Stop the optional services with the same pair of Compose files:

```powershell
docker compose -f compose.yaml -f compose.model.yaml down --volumes
```

This removes demo socket volumes, not the external `guardian-model-weights`
volume. Remove that named weights volume separately only when you intend to
discard your imported model.
