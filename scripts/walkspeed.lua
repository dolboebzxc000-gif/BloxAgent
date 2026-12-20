-- walkspeed.lua - скорость ходьбы. Сервер может клампить значение.
-- Поставь обратно 16, когда закончил: меньше поводов для вопросов.

local SPEED = 40

local player = game:GetService("Players").LocalPlayer
if not player then
    error("no LocalPlayer: executor вне игры?")
end
if not player.Character then
    error("character=nil: персонаж не заспавнен")
end

local humanoid = player.Character:FindFirstChildOfClass("Humanoid")
if not humanoid then
    error("Humanoid не найден")
end

local before = humanoid.WalkSpeed
humanoid.WalkSpeed = SPEED
print(string.format("walkspeed: %.1f -> %.1f", before, humanoid.WalkSpeed))
return humanoid.WalkSpeed
