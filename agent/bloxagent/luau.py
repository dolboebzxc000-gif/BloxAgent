"""Готовые Luau-сниппеты для cmd=exec: players/local_player/position/teleport/walkspeed/hover.

Сниппеты клиентские: payload выполняет их в Luau VM игры, сервер про них не знает.
Каждый скрипт печатает результат через print и возвращает значение — оно приедет
в поле result ответа exec.
"""

from __future__ import annotations

import math
from typing import Callable, Dict, Tuple

PRELUDE = """local Players = game:GetService("Players")

local function lp()
    local player = Players.LocalPlayer
    if not player then
        error("no LocalPlayer: executor запущен вне игры?")
    end
    return player
end

local function character()
    local model = lp().Character
    if not model then
        error("character=nil: персонаж не заспавнен")
    end
    return model
end

local function part(name)
    local inst = character():FindFirstChild(name)
    if not inst then
        error(name .. " не найден")
    end
    return inst
end"""


def _script(*body: str) -> str:
    return "\n".join(["-- bloxagent snippet"] + [PRELUDE] + list(body)) + "\n"


def _number(value, name: str) -> float:
    if isinstance(value, bool):
        raise ValueError("%s: ожидалось число, пришёл bool" % name)
    try:
        result = float(value)
    except (TypeError, ValueError):
        raise ValueError("%s: ожидалось число, пришло %r" % (name, value)) from None
    if not math.isfinite(result):
        raise ValueError("%s: нужно конечное число, пришло %r" % (name, value))
    return result


def _lua_number(value: float) -> str:
    text = ("%.6f" % value).rstrip("0").rstrip(".")
    return text if text not in ("", "-0") else "0"


def players() -> str:
    """Список игроков: имя, display, UserId, команда, дистанция до локального игрока."""
    return _script(
        'local list = Players:GetPlayers()',
        'local me = Players.LocalPlayer',
        'local origin = nil',
        'if me and me.Character then',
        '    local pivot = me.Character:GetPivot()',
        '    origin = pivot.Position',
        'end',
        'for _, player in ipairs(list) do',
        '    local team = player.Team and player.Team.Name or "none"',
        '    local dist = -1',
        '    if origin and player.Character then',
        '        dist = (player.Character:GetPivot().Position - origin).Magnitude',
        '    end',
        '    print(string.format("%s | display=%s | id=%d | team=%s | dist=%.1f",',
        '        player.Name, player.DisplayName, player.UserId, team, dist))',
        'end',
        'print(string.format("players=%d", #list))',
        'return #list',
    )


def local_player() -> str:
    """Данные локального игрока: имя, id, команда, здоровье, speed, позиция."""
    return _script(
        'local player = lp()',
        'local team = player.Team and player.Team.Name or "none"' ,
        'print(string.format("name=%s display=%s id=%d team=%s",',
        '    player.Name, player.DisplayName, player.UserId, team))',
        'local model = player.Character',
        'if not model then',
        '    print("character=nil")',
        '    return player.Name',
        'end',
        'local hum = model:FindFirstChildOfClass("Humanoid")',
        'if hum then',
        '    print(string.format("health=%.0f/%.0f walkspeed=%.1f",',
        '        hum.Health, hum.MaxHealth, hum.WalkSpeed))',
        'end',
        'local root = model:FindFirstChild("HumanoidRootPart")',
        'if root then',
        '    print(string.format("pos=%.1f, %.1f, %.1f",',
        '        root.Position.X, root.Position.Y, root.Position.Z))',
        'end',
        'return player.Name',
    )


def position() -> str:
    """Позиция персонажа (pivot модели)."""
    return _script(
        'local pivot = character():GetPivot()',
        'print(string.format("pos=%.2f, %.2f, %.2f",',
        '    pivot.Position.X, pivot.Position.Y, pivot.Position.Z))',
        'return string.format("%.2f, %.2f, %.2f",',
        '    pivot.Position.X, pivot.Position.Y, pivot.Position.Z)',
    )


def teleport(x, y, z) -> str:
    """Телепорт персонажа в точку (x, y, z) через Model:PivotTo."""
    coords = [_number(x, "x"), _number(y, "y"), _number(z, "z")]
    for axis, value in zip("xyz", coords):
        if abs(value) > 1.0e6:
            raise ValueError("%s=%r вне разумных границ карты" % (axis, value))
    target = "CFrame.new(%s, %s, %s)" % tuple(_lua_number(v) for v in coords)
    return _script(
        'local model = character()',
        'local before = model:GetPivot().Position',
        'model:PivotTo(' + target + ')',
        'local after = model:GetPivot().Position',
        'print(string.format("teleport: %.1f, %.1f, %.1f -> %.1f, %.1f, %.1f",',
        '    before.X, before.Y, before.Z, after.X, after.Y, after.Z))',
        'print("если сервер откатил позицию — это серверный античит, не ошибка скрипта")',
        'return string.format("%.1f, %.1f, %.1f", after.X, after.Y, after.Z)',
    )


def walkspeed(speed) -> str:
    """Ставит Humanoid.WalkSpeed; сервер вправе клампить."""
    value = _number(speed, "speed")
    if not (0.0 <= value <= 500.0):
        raise ValueError("speed должен быть 0..500, пришло %r" % (speed,))
    return _script(
        'local hum = character():FindFirstChildOfClass("Humanoid")',
        'if not hum then',
        '    error("Humanoid не найден")',
        'end',
        'local before = hum.WalkSpeed',
        'hum.WalkSpeed = ' + _lua_number(value),
        'print(string.format("walkspeed: %.1f -> %.1f", before, hum.WalkSpeed))',
        'return hum.WalkSpeed',
    )


def hover(enabled: bool = True) -> str:
    """Hover: якорит HumanoidRootPart (Anchored), выключается тем же вызовом с off."""
    if not isinstance(enabled, bool):
        raise ValueError("enabled должен быть bool, пришло %r" % (enabled,))
    flag = "true" if enabled else "false"
    return _script(
        'local root = part("HumanoidRootPart")',
        'root.Anchored = ' + flag,
        'print("hover=" .. tostring(root.Anchored))',
        'print("Anchored клиентский: серверная физика может дёрнуть персонажа при движении")',
        'return root.Anchored',
    )


SNIPPETS: Dict[str, Callable[..., str]] = {
    "players": players,
    "local_player": local_player,
    "position": position,
    "teleport": teleport,
    "walkspeed": walkspeed,
    "hover": hover,
}

SNIPPET_NAMES: Tuple[str, ...] = tuple(sorted(SNIPPETS))


def render(name: str, *args, **kwargs) -> str:
    """Собирает сниппет по имени: render("teleport", 0, 50, 0)."""
    try:
        builder = SNIPPETS[name]
    except KeyError:
        raise ValueError("неизвестный сниппет %r, есть: %s" % (name, ", ".join(SNIPPET_NAMES))) from None
    return builder(*args, **kwargs)

