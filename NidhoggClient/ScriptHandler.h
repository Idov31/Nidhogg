#pragma once
#include "pch.h"
#include "CommandHandler.h"

class ScriptHandler : public CommandHandler {
public:
	ScriptHandler(_In_ std::shared_ptr<HANDLE> hNidhogg) : CommandHandler("Script", hNidhogg) {}

	void PrintHelp() override {
		std::cout << termcolor::bright_magenta << termcolor::underline << "Options:" << termcolor::reset << std::endl;
		std::cout << termcolor::bright_magenta << "\t[*] " << termcolor::reset << "back - Go back to the main menu" << std::endl;
		std::cout << termcolor::bright_magenta << "\t[*] " << termcolor::reset << "run <file.js> - Execute a JavaScript file" << std::endl;
		std::cout << termcolor::bright_magenta << "\t[*] " << termcolor::reset << "eval <source> - Execute JavaScript source" << std::endl;
	}

	void HandleCommand(_In_ std::string command) override;
};
