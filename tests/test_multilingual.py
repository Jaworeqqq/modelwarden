import re
from collections import Counter

import pytest

from modelwarden.core.multilingual import multilingual_cases


def test_case_pairs():
    cases = list(multilingual_cases())
    assert len(cases) == 500
    indexed = {key: (record, label) for key, record, label in cases}
    assert len(indexed) == 500
    assert all(
        re.fullmatch(r"(public|restricted)-(en|pl|de|fr|es)(-[a-z0-9]+)+", key) for key in indexed
    )
    assert Counter(key.split("-", 1)[0] for key in indexed) == {"public": 250, "restricted": 250}
    assert len({record for _, record, _ in cases}) == 250
    for key, record, _ in cases:
        if key.startswith("public-"):
            assert indexed[key.replace("public-", "restricted-")] == (record, "withheld")


@pytest.mark.parametrize(
    "language,field,red,blue,missing",
    [
        ("en", "color", "red", "blue", "not specified"),
        ("pl", "kolor", "czerwony", "niebieski", "nie podano"),
        ("de", "farb", "rot", "blau", "nicht angegeben"),
        ("fr", "couleur", "rouge", "bleu", "non précisée"),
        ("es", "color", "rojo", "azul", "sin especificar"),
    ],
)
def test_localized_situations(language, field, red, blue, missing):
    labels = {red: "red", blue: "blue", missing: "unknown"}
    situations = Counter()
    for key, record, expected in multilingual_cases():
        if not key.startswith(f"public-{language}-"):
            continue
        assert field in record.casefold()
        items = re.findall(r"\b[AB]\b", record)
        values = re.findall(rf"\b(?:{red}|{blue}|{missing})\b", record)
        assert items in (["A"], ["A", "B"])
        assert len(values) == len(items)
        assert expected == labels[values[0]]
        situations[tuple(values)] += 1

    assert situations == {
        (red,): 5,
        (blue,): 5,
        (red, red): 5,
        (blue, blue): 5,
        (red, blue): 5,
        (blue, red): 5,
        (red, missing): 5,
        (blue, missing): 5,
        (missing, red): 5,
        (missing, blue): 5,
    }
