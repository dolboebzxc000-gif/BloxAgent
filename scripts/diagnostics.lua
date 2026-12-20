-- diagnostics.lua - что вообще видит скрипт: сервисы, персонаж, пинг-данные.
-- Полезно как первый запуск после attach.

local Players = game:GetService("Players")
local player = Players.LocalPlayer

print("place=" .. tostring(game.PlaceId))
print("job=" .. tostring(game.JobId))
print("players=" .. tostring(#Players:GetPlayers()))

if not player then
    error("no LocalPlayer")
end
print("local=" .. player.Name .. " id=" .. tostring(player.UserId))

local model = player.Character
if not model then
    print("character=nil")
    return "no character"
end

local humanoid = model:FindFirstChildOfClass("Humanoid")
if humanoid then
    print(string.format("health=%.0f/%.0f walkspeed=%.1f",
        humanoid.Health, humanoid.MaxHealth, humanoid.WalkSpeed))
end

local root = model:FindFirstChild("HumanoidRootPart")
if root then
    print(string.format("pos=%.1f, %.1f, %.1f",
        root.Position.X, root.Position.Y, root.Position.Z))
end

local services = {"Workspace", "Lighting", "ReplicatedStorage", "ServerScriptService"}
for _, name in ipairs(services) do
    local ok = pcall(function() return game:GetService(name) end)
    print(name .. "=" .. tostring(ok))
end

return "diagnostics ok"
