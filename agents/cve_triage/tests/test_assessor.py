"""All providers build the same structured-output chain; no network calls."""

import pytest

from cve_triage.assess import Assessment, LLMAssessor


@pytest.mark.parametrize(
    "provider,model,expected",
    [
        ("anthropic", None, "anthropic:claude-haiku-5-5"),
        ("openai", None, "openai:gpt-6-luna"),
        ("openai", "gpt-5.6-luna", "openai:gpt-5.6-luna"),
        ("ollama", None, "ollama:qwen3.5:9b"),
        ("ollama", "llama3.1:8b", "ollama:llama3.1:8b"),
    ],
)
def test_providers(monkeypatch, provider, model, expected):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    a = LLMAssessor(provider, model)
    assert a.model == expected and a([]) == []


def test_openai_reasoning_effort(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    assert LLMAssessor("openai").llm.reasoning_effort == "low"
    assert (
        LLMAssessor("openai", reasoning_effort="medium").llm.reasoning_effort
        == "medium"
    )


def test_unknown_provider():
    with pytest.raises(ValueError, match="unknown provider"):
        LLMAssessor("mistral")


OLLAMA_VARS = (
    "OLLAMA_BASE_URL",
    "OLLAMA_NUM_CTX",
    "OLLAMA_NUM_PREDICT",
    "OLLAMA_TIMEOUT_S",
)


@pytest.fixture
def chat_ollama(monkeypatch):
    """Replace ChatOllama with a recorder; the developer's own OLLAMA_* settings are cleared."""
    import langchain_ollama

    for var in OLLAMA_VARS:
        monkeypatch.delenv(var, raising=False)
    calls: list[dict] = []

    class Recorder:
        def __init__(self, **kwargs):
            calls.append(kwargs)

        def with_structured_output(self, schema, include_raw=False):
            return ("chain", schema, include_raw)

    monkeypatch.setattr(langchain_ollama, "ChatOllama", Recorder)
    return calls


def test_ollama_defaults(chat_ollama):
    a = LLMAssessor("ollama")
    (kw,) = chat_ollama
    assert kw == {
        "model": "qwen3.5:9b",
        "base_url": "http://localhost:11434",
        "reasoning": False,
        "num_ctx": 8192,
        "num_predict": 1024,
        "client_kwargs": {"timeout": 300.0},
    }
    assert kw["reasoning"] is False
    assert a.chain == ("chain", Assessment, True)


def test_ollama_environment_overrides(chat_ollama, monkeypatch):
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://gpu-box:11500")
    monkeypatch.setenv("OLLAMA_NUM_CTX", "16384")
    monkeypatch.setenv("OLLAMA_NUM_PREDICT", "2048")
    monkeypatch.setenv("OLLAMA_TIMEOUT_S", "600.5")
    LLMAssessor("ollama", "llama3.1:8b")
    (kw,) = chat_ollama
    assert kw["model"] == "llama3.1:8b"
    assert kw["base_url"] == "http://gpu-box:11500"
    assert kw["num_ctx"] == 16384 and isinstance(kw["num_ctx"], int)
    assert kw["num_predict"] == 2048 and isinstance(kw["num_predict"], int)
    assert kw["client_kwargs"] == {"timeout": 600.5}
    assert kw["reasoning"] is False


def test_ollama_empty_variables_count_as_unset(chat_ollama, monkeypatch):
    for var in OLLAMA_VARS:
        monkeypatch.setenv(var, "")
    LLMAssessor("ollama")
    (kw,) = chat_ollama
    assert kw["base_url"] == "http://localhost:11434"
    assert (kw["num_ctx"], kw["num_predict"]) == (8192, 1024)
    assert kw["client_kwargs"] == {"timeout": 300.0}


def test_ollama_ignores_reasoning_effort(chat_ollama):
    LLMAssessor("ollama", reasoning_effort="high")
    (kw,) = chat_ollama
    assert "reasoning_effort" not in kw and kw["reasoning"] is False
