-- players.lua - кто в игре и как далеко.
-- Ничего не меняет: только читает Players и позиции моделей.

local Players = game:GetService("Players")
local list = Players:GetPlayers()
local me = Players.LocalPlayer

local origin = nil
if me and me.Character then
    origin = me.Character:GetPivot().Position
end

for _, player in ipairs(list) do
    local team = "none"
    if player.Team then
        team = player.Team.Name
    end
    local dist = -1
    if origin and player.Character then
        dist = (player.Character:GetPivot().Position - origin).Magnitude
    end
    print(string.format("%s | id=%d | team=%s | dist=%.1f",
        player.Name, player.UserId, team, dist))
end

print(string.format("players=%d", #list))
return #list
