"""_model_dict splits a model string into provider/model for match metadata (M6.x).

Real models use "<provider>/<model>" (slash); the pseudo-providers fake:scripted, ref:<name> and
external use a colon or are bare. Neither form should double the whole string into both fields.
"""

from purplebox.controller.match import _model_dict


def test_openai_compatible_nested_model_does_not_double() -> None:
    d = _model_dict("openai-compatible/deepseek/deepseek-v4.1-flash-1214")
    assert d == {"provider": "openai-compatible", "model": "deepseek/deepseek-v4.1-flash-1214"}


def test_ollama_tag_stays_with_the_model() -> None:
    assert _model_dict("ollama/llama3.1:8b") == {"provider": "ollama", "model": "llama3.1:8b"}


def test_fake_and_ref_pseudo_providers_split_on_colon() -> None:
    assert _model_dict("fake:scripted") == {"provider": "fake", "model": "scripted"}
    assert _model_dict("ref:nothing") == {"provider": "ref", "model": "nothing"}


def test_bare_pseudo_provider_falls_back_to_itself() -> None:
    assert _model_dict("external") == {"provider": "external", "model": "external"}
