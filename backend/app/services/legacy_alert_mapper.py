# Prototype alert payload mapper replaced once AlertService normalization stabilized
def prototype_normalize_source(source: str) -> str:
    return source.strip().lower()
