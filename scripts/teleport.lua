-- teleport.lua - перенос персонажа в точку. Координаты правь здесь.
-- Телепорт клиентский: сервер вправе откатить позицию (это не ошибка скрипта).

local TARGET = Vector3.new(0, 50, 0)

local Players = game:GetService("Players")
local player = Players.LocalPlayer
if not player then
    error("no LocalPlayer: executor вне игры?")
end
if not player.Character then
    error("character=nil: персонаж не заспавнен")
end

local model = player.Character
local before = model:GetPivot().Position
model:PivotTo(CFrame.new(TARGET))
local after = model:GetPivot().Position

print(string.format("move: %.1f, %.1f, %.1f -> %.1f, %.1f, %.1f",
    before.X, before.Y, before.Z, after.X, after.Y, after.Z))
return string.format("%.1f, %.1f, %.1f", after.X, after.Y, after.Z)
