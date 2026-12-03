"""Minimal deterministic JSONL emitter starter for Sentinel.

Generates illustrative benign events only. Threat scenario generation, hidden ground
truth, Wazuh integration and production-grade scheduling are intentionally separate
implementation tasks.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


class SimulationClock:
    def __init__(self, start: datetime, speed: float = 1.0) -> None:
        if speed <= 0:
            raise ValueError("clock speed must be positive")
        self.start = start
        self.speed = speed
        self.wall_start = datetime.now(timezone.utc)

    def now(self) -> datetime:
        elapsed = (datetime.now(timezone.utc) - self.wall_start).total_seconds()
        return self.start + timedelta(seconds=elapsed * self.speed)


class JsonlPublisher:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path

    def publish(self, event: dict[str, Any]) -> None:
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, separators=(",", ":")) + "\n")


class SyntheticEmitter:
    def __init__(
        self,
        output: Path,
        simulation_id: str,
        seed: int,
        rate: float,
        clock_speed: float,
    ) -> None:
        if rate <= 0:
            raise ValueError("events per second must be positive")
        self.rng = random.Random(seed)
        self.publisher = JsonlPublisher(output)
        self.simulation_id = simulation_id
        self.rate = rate
        self.clock = SimulationClock(
            datetime(2026, 12, 1, tzinfo=timezone.utc), clock_speed
        )
        self.sequence = 0
        self.users = ["user_0042", "user_0018", "user_0087", "user_0007", "service_0014"]
        self.hosts = ["endpoint_0081", "endpoint_0049", "endpoint_0120"]

    def generate_event(self) -> dict[str, Any]:
        self.sequence += 1
        category = self.rng.choices(
            ["authentication", "database", "endpoint", "cloud"],
            weights=[40, 25, 20, 15],
            k=1,
        )[0]
        now = self.clock.now()
        event_id = f"{self.simulation_id}-{self.sequence:012d}"
        user_id = self.rng.choice(self.users)
        host_id = self.rng.choice(self.hosts)

        event: dict[str, Any] = {
            "schema_version": "1.0",
            "event_id": event_id,
            "simulation_id": self.simulation_id,
            "event_time": now.isoformat(),
            "ingested_at": datetime.now(timezone.utc).isoformat(),
            "source": {"type": category, "name": f"synthetic-{category}-source"},
            "event": {"category": category, "outcome": "success"},
            "user": {"id": user_id},
            "host": {"id": host_id},
            "classification": "internal",
            "observer": {
                "vendor": "sentinel-simulator",
                "product": "enterprise-event-generator",
            },
        }

        if category == "authentication":
            event["event"]["action"] = "authentication.login"
            event["identity"] = {"provider": "microsoft_entra", "method": "multifactor"}
        elif category == "database":
            event["event"]["action"] = "customer_record.read"
            event["resource"] = {
                "id": f"customer_{self.rng.randint(1, 10000):05d}",
                "type": "customer_record",
                "classification": "confidential",
            }
            event["classification"] = "confidential"
        elif category == "endpoint":
            event["event"]["action"] = "process.observed"
            event["process"] = {
                "name": self.rng.choice(["browser", "editor", "terminal", "office"])
            }
        else:
            event["event"]["action"] = "azure.resource.read"
            event["resource"] = {
                "id": "azure_subscription_001",
                "type": "cloud_subscription",
                "classification": "internal",
            }

        return event

    async def run(self, simulated_seconds: int) -> None:
        if simulated_seconds <= 0:
            raise ValueError("simulated duration must be positive")
        end_time = self.clock.now() + timedelta(seconds=simulated_seconds)

        while self.clock.now() < end_time:
            self.publisher.publish(self.generate_event())
            delay = self.rng.expovariate(self.rate)
            await asyncio.sleep(delay / self.clock.speed)


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("./events.jsonl"))
    parser.add_argument("--simulation-id", default="AU-ENTERPRISE-001")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--rate", type=float, default=2.0)
    parser.add_argument("--clock-speed", type=float, default=1.0)
    parser.add_argument("--duration-seconds", type=int, default=3600)
    args = parser.parse_args()

    emitter = SyntheticEmitter(
        output=args.output,
        simulation_id=args.simulation_id,
        seed=args.seed,
        rate=args.rate,
        clock_speed=args.clock_speed,
    )
    await emitter.run(args.duration_seconds)


if __name__ == "__main__":
    asyncio.run(main())
