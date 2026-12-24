#include "pch.h"
#include "NidhoggClient.h"

int main(int argc, char* argv[]) {
	if (!EnableColors())
		std::cerr << "Failed to enable colors in console :(" << std::endl;
	PrintAsciiArt();

	try {
		NidhoggInterface nidhoggInterface = NidhoggInterface();

		if (argc == 1) {
			nidhoggInterface.HandleCommands();
		}
		else if (argc >= 3) {
			std::string command = argv[2];
			for (int i = 3; i < argc; i++) {
				command += ' ';
				command += argv[i];
			}
			nidhoggInterface.HandleCommand(argv[1], command);
		}
		else {
			std::cerr << termcolor::underline << termcolor::red << "Invalid number of arguments!" << termcolor::reset << std::endl;
			std::cerr << "\t" << argv[0] << std::endl;
			std::cerr << "\t" << argv[0] << " <handler> \"<command> [arguments]\"" << std::endl;
			std::cerr << "\t" << argv[0] << " <handler> <command> [arguments]" << std::endl;
			return ERROR_INVALID_PARAMETER;
		}
	}
	catch (const NidhoggInterfaceException& e) {
		std::cerr << "Error: " << e.what() << std::endl;
		return ERROR_BAD_ENVIRONMENT;
	}
	return ERROR_SUCCESS;
}
