-- hello.lua - минимальная проверка: дошли ли мы до Luau VM.
-- Запуск из MCP: blox_run_script {"path": "hello.lua"}
-- Из CLI:        run_cli.py exec --file scripts\hello.lua

print("hello from bloxagent")
print("place=" .. tostring(game.PlaceId) .. " job=" .. tostring(game.JobId))
print("players=" .. tostring(#game:GetService("Players"):GetPlayers()))

local version = tostring(game.PlaceVersion)
print("place_version=" .. version)
return "hello ok"
