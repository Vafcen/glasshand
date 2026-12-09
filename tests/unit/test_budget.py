import pytest
from tests.budget import approx_tokens, percentile, session_tokens, visible_text


def test_approx_tokens_rounds_up() -> None:
    assert approx_tokens("") == 0
    assert approx_tokens("a") == 1
    assert approx_tokens("a" * 7) == 2
    assert approx_tokens("a" * 8) == 3


def test_visible_text_skips_images() -> None:
    result = {
        "content": [
            {"type": "image", "data": "x" * 1000, "mimeType": "image/png"},
            {"type": "text", "text": "one"},
            {"type": "text", "text": "two"},
        ]
    }
    assert visible_text(result) == "one\ntwo"
    assert session_tokens([result, result]) == 2 * approx_tokens("one\ntwo")


def test_percentile_nearest_rank() -> None:
    values = [float(n) for n in range(1, 31)]
    assert percentile(values, 0.95) == 29.0
    assert percentile(values, 0.5) == 15.0
    assert percentile([3.0], 0.95) == 3.0


@pytest.mark.parametrize("fraction", [0.0, 1.5])
def test_percentile_rejects_bad_input(fraction: float) -> None:
    with pytest.raises(ValueError, match="percentile"):
        percentile([1.0], fraction)
    with pytest.raises(ValueError, match="percentile"):
        percentile([], 0.5)
