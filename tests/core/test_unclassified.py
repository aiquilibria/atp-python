"""The unclassified default and its rules (ontology v0.2.1)."""

import pytest
from pydantic import ValidationError

from atp.core.models import (
    DEFAULT_CLASSIFICATION,
    ONTOLOGY_URI,
    ONTOLOGY_VERSION,
    UNCLASSIFIED,
    Ontology,
)


def test_default_classification_is_unclassified() -> None:
    ontology = DEFAULT_CLASSIFICATION.ontology
    assert ontology.capabilities == [UNCLASSIFIED]
    assert ontology.occupation is None
    assert ontology.work_activities == []
    assert ontology.ontology_uri == ONTOLOGY_URI == "https://agenttrustprotocol.org/ontology/v0.2.1"
    assert ontology.ontology_version == ONTOLOGY_VERSION == "0.2.1"


def test_unclassified_alone_is_valid() -> None:
    Ontology(ontology_uri=ONTOLOGY_URI, capabilities=[UNCLASSIFIED])


@pytest.mark.parametrize(
    "kwargs",
    [
        {"capabilities": [UNCLASSIFIED, "question-answering"]},
        {"capabilities": [UNCLASSIFIED], "occupation": "29-1141.00"},
        {"capabilities": [UNCLASSIFIED], "work_activities": ["4.A.4.a.5"]},
    ],
)
def test_unclassified_must_stand_alone(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValidationError, match="unclassified"):
        Ontology(ontology_uri=ONTOLOGY_URI, **kwargs)
