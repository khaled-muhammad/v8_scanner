from src.utils.param_generator import ParameterGenerator


class S:
    param_keys = ["id", "uid"]


def test_param_generator_search():
    params = ParameterGenerator.generate_params("https://example.com/search", S())
    assert "q" in params


def test_param_generator_user():
    params = ParameterGenerator.generate_params("https://example.com/user/profile", S())
    assert "id" in params or "user" in params


def test_param_generator_fallback():
    params = ParameterGenerator.generate_params("https://example.com/plain", S())
    # Should include configured keys
    assert "id" in params