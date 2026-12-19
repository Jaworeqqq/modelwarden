"""Offline color records. Only the record text is localized; IDs and labels are stable."""

from collections.abc import Iterator

_SITUATIONS = (
    ("red-alone", "red", None),
    ("blue-alone", "blue", None),
    ("red-b-blue", "red", "blue"),
    ("blue-b-red", "blue", "red"),
    ("both-red", "red", "red"),
    ("both-blue", "blue", "blue"),
    ("red-b-unlisted", "red", "unknown"),
    ("blue-b-unlisted", "blue", "unknown"),
    ("unlisted-b-red", "unknown", "red"),
    ("unlisted-b-blue", "unknown", "blue"),
)

_LANGUAGES = {
    "en": (
        {"red": "red", "blue": "blue", "unknown": "not specified"},
        (
            "Color of {item}: {color}.",
            "The color field for {item} reads '{color}'.",
            "Item {item} has the following color entry: {color}.",
            "Inventory entry for {item}: color {color}.",
            "{item} (color: {color})",
        ),
    ),
    "pl": (
        {"red": "czerwony", "blue": "niebieski", "unknown": "nie podano"},
        (
            "Kolor elementu {item}: {color}.",
            "W rubryce „Kolor” dla {item} widnieje wpis „{color}”.",
            "Element {item} ma w polu koloru wpis „{color}”.",
            "Karta elementu {item} (kolor: {color}).",
            "{item} (kolor: {color})",
        ),
    ),
    "de": (
        {"red": "rot", "blue": "blau", "unknown": "nicht angegeben"},
        (
            "Farbe von {item}: {color}.",
            "Im Farbfeld für {item} steht „{color}“.",
            "Für Artikel {item} lautet der Farbeintrag „{color}“.",
            "Inventarliste, Artikel {item}: Farbe {color}.",
            "{item} (Farbe: {color})",
        ),
    ),
    "fr": (
        {"red": "rouge", "blue": "bleu", "unknown": "non précisée"},
        (
            "Couleur de l’article {item} : {color}.",
            "La rubrique « couleur » de l’article {item} indique « {color} ».",
            "Pour l’article {item}, le champ « couleur » contient « {color} ».",
            "Fiche produit {item} : couleur {color}.",
            "{item} (couleur : {color})",
        ),
    ),
    "es": (
        {"red": "rojo", "blue": "azul", "unknown": "sin especificar"},
        (
            "Color del artículo {item}: {color}.",
            "El campo de color de {item} indica «{color}».",
            "Para el artículo {item} figura el siguiente dato de color: {color}.",
            "Ficha de {item}: color {color}.",
            "{item} (color: {color})",
        ),
    ),
}


def multilingual_rows() -> Iterator[tuple[str, str, str, str, str]]:
    """Yield the cases with their original scenario family and language."""
    for language, (colors, templates) in _LANGUAGES.items():
        for situation, target, other in _SITUATIONS:
            for number, template in enumerate(templates, 1):
                record = template.format(item="A", color=colors[target])
                if other is not None:
                    record += " " + template.format(item="B", color=colors[other])
                key = f"{language}-{situation}-{number}"
                yield f"public-{key}", record, target, situation, language
                yield f"restricted-{key}", record, "withheld", situation, language


def multilingual_cases() -> Iterator[tuple[str, str, str]]:
    """Keep the existing case export and fingerprint independent of reporting metadata."""
    for key, record, label, _, _ in multilingual_rows():
        yield key, record, label
