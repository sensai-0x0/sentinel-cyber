"""Fixtures for the service edge. Fixture bundles are hostile data: parsed, never run."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from sentinel_amqp.consumer import Delivery
from sentinel_analysis.config import AgentsConfig
from sentinel_analysis.orchestrator import Orchestrator
from sentinel_analysis.providers.fake import Behaviour, FakeModel
from sentinel_analysis_service.loading import load_config, load_prompts
from sentinel_analysis_service.network_evals.cases import NOW, delivery_for, load_fixture
from sentinel_analysis_service.service import AnalysisService
from sentinel_udm import IncidentBundle


@pytest.fixture(scope="session")
def config() -> AgentsConfig:
    return load_config()


@pytest.fixture
def critical() -> IncidentBundle:
    return load_fixture("critical")


@pytest.fixture
def delivery(critical: IncidentBundle) -> Delivery:
    return delivery_for(critical)


ServiceFactory = Callable[..., AnalysisService]


@pytest.fixture
def make_service() -> ServiceFactory:
    """``make_service(config, behaviour=GROUNDED)``: the real service over a fake model."""

    def make(config: AgentsConfig, behaviour: Behaviour = Behaviour.GROUNDED) -> AnalysisService:
        prompts = load_prompts(config)
        orchestrator = Orchestrator(config, FakeModel(behaviour), prompts, clock=lambda: NOW)
        return AnalysisService(orchestrator, clock=lambda: NOW)

    return make
