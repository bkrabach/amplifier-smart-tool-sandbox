# claim

Legacy one-step handoff is retired in0.10. This command fails with handoff-acceptance-required and leaves ownership unchanged. Use lease --action offer as current owner, followed by lease --action accept as receiver with the returned nonce/generation.

Legacy arguments: --instance-id, --owner, --new-owner, --generation, --state-root. They no longer imply receiving-owner acceptance. Named domain errors exit1; invocation errors exit2. Read lease --help for the working deterministic handoff/recovery workflow.
