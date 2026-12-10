"""Independent Python Poseidon sponge for P2.5.2.

This module reproduces the Arkworks ``PoseidonSponge`` used by the frozen
P2-A circuit. It is an independent implementation: it does not call the Rust
adapter to obtain expected values.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Sequence

_DEFAULT_PARAMS = (
    Path(__file__).resolve().parents[2]
    / "experiments"
    / "p3_a_runtime_proof_admission"
    / "testdata"
    / "poseidon_parameters.json"
)


class PoseidonParametersError(ValueError):
    pass


def _field(value: str) -> int:
    if value.startswith("0x"):
        return int.from_bytes(bytes.fromhex(value[2:]), "little")
    return int(value, 10)


class PoseidonSponge:
    def __init__(self, parameters: dict | None = None, path: str | Path | None = None) -> None:
        if parameters is None:
            source = Path(path) if path is not None else _DEFAULT_PARAMS
            parameters = json.loads(source.read_text(encoding="utf-8"))
        try:
            self.modulus = _field(parameters["field_modulus"])
            self.rate = int(parameters["rate"])
            self.capacity = int(parameters["capacity"])
            self.full_rounds = int(parameters["full_rounds"])
            self.partial_rounds = int(parameters["partial_rounds"])
            self.alpha = int(parameters["alpha"])
            self.ark = [[_field(x) for x in row] for row in parameters["ark"]]
            self.mds = [[_field(x) for x in row] for row in parameters["mds"]]
        except (KeyError, TypeError, ValueError) as exc:
            raise PoseidonParametersError(f"invalid Poseidon parameter file: {exc}") from exc
        self.width = self.rate + self.capacity
        if self.width != 3 or len(self.ark) != self.full_rounds + self.partial_rounds:
            raise PoseidonParametersError("unsupported Poseidon parameter shape")
        if len(self.mds) != self.width or any(len(row) != self.width for row in self.mds):
            raise PoseidonParametersError("invalid MDS matrix")

    def _permute(self, state: list[int]) -> None:
        p = self.modulus
        half = self.full_rounds // 2
        for round_index in range(half):
            self._ark(state, round_index)
            for i in range(self.width):
                state[i] = pow(state[i], self.alpha, p)
            self._mds(state)
        for round_index in range(half, half + self.partial_rounds):
            self._ark(state, round_index)
            state[0] = pow(state[0], self.alpha, p)
            self._mds(state)
        for round_index in range(half + self.partial_rounds, self.full_rounds + self.partial_rounds):
            self._ark(state, round_index)
            for i in range(self.width):
                state[i] = pow(state[i], self.alpha, p)
            self._mds(state)

    def _ark(self, state: list[int], round_index: int) -> None:
        p = self.modulus
        for i in range(self.width):
            state[i] = (state[i] + self.ark[round_index][i]) % p

    def _mds(self, state: list[int]) -> None:
        p = self.modulus
        old = state[:]
        for i in range(self.width):
            total = 0
            for j in range(self.width):
                total += old[j] * self.mds[i][j]
            state[i] = total % p

    def hash(self, values: Sequence[int]) -> int:
        p = self.modulus
        state = [0] * self.width
        index = 0
        position = 0
        while index < len(values):
            take = min(self.rate, len(values) - index)
            for j in range(take):
                state[self.capacity + position + j] = (
                    state[self.capacity + position + j] + values[index + j]
                ) % p
            index += take
            position += take
            if index < len(values):
                self._permute(state)
                position = 0
        self._permute(state)
        return state[self.capacity] % p


def domain_fr(domain: str, modulus: int) -> int:
    return int.from_bytes(domain.encode("utf-8"), "little") % modulus
