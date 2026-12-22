"""LLM layer: provider clients and the detection-pack generator.

- ``base.py``             provider-neutral types (``LLMClient``, ``LLMReply``).
- ``anthropic_client.py`` Claude through the official Anthropic SDK.
- ``openai_client.py``    OpenAI and OpenAI-compatible chat completions.
- ``providers.py``        provider catalogue and client factory.
- ``config.py``           saved settings (API keys encrypted at rest).
- ``generate.py``         turns a CVE brief into a detection pack (single call).

Nothing here performs a network scan or runs generated code. Generation is a
pure text-in / JSON-out call; execution of the *non-intrusive* discovery check
is handled separately in ``app/discovery.py`` against a lab target you provide.
"""
