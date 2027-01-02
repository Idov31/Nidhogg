#include "pch.h"
#include "ScriptHandler.h"

/*
* Description:
* HandleCommand is responsible for executing JavaScript from a file or inline source.
*
* Parameters:
* @command [_In_ std::string] -- The command to be handled.
*
* Returns:
* There is no return value.
*/
void ScriptHandler::HandleCommand(_In_ std::string command) {
	constexpr size_t requestHeaderSize = offsetof(IoctlScriptRequest, Source);
	constexpr size_t responseHeaderSize = offsetof(IoctlScriptResponse, Text);
	std::string source;

	if (command.starts_with("run ")) {
		std::string path = command.substr(4);
		if (path.size() >= 2 && path.front() == '"' && path.back() == '"')
			path = path.substr(1, path.size() - 2);

		std::ifstream input(path, std::ios::binary | std::ios::ate);
		if (!input) {
			std::cerr << "Failed to open script file: " << path << std::endl;
			return;
		}

		const std::streamoff length = input.tellg();
		if (length <= 0 || length > static_cast<std::streamoff>(SCRIPT_MAX_SOURCE_SIZE)) {
			std::cerr << "Script file is empty or exceeds " << SCRIPT_MAX_SOURCE_SIZE << " bytes." << std::endl;
			return;
		}

		source.resize(static_cast<size_t>(length));
		input.seekg(0);
		if (!input.read(source.data(), static_cast<std::streamsize>(source.size()))) {
			std::cerr << "Failed to read script file: " << path << std::endl;
			return;
		}
	}
	else if (command.starts_with("eval ")) {
		source = command.substr(5);
	}
	else {
		std::cerr << "Invalid script command." << std::endl;
		PrintHelp();
		return;
	}

	if (source.empty() || source.size() > SCRIPT_MAX_SOURCE_SIZE) {
		std::cerr << "Script must contain 1 to " << SCRIPT_MAX_SOURCE_SIZE << " bytes." << std::endl;
		return;
	}

	std::vector<unsigned char> request(requestHeaderSize + source.size());
	auto* requestData = reinterpret_cast<IoctlScriptRequest*>(request.data());
	requestData->Version = SCRIPT_ABI_VERSION;
	requestData->SourceLength = static_cast<ULONG>(source.size());
	memcpy(requestData->Source, source.data(), source.size());

	std::vector<unsigned char> response(responseHeaderSize + SCRIPT_MAX_RESULT_SIZE);
	DWORD returned = 0;
	if (!NidhoggDeviceControl(*hNidhogg.get(), IOCTL_EXEC_SCRIPT,
		request.data(), static_cast<DWORD>(request.size()),
		response.data(), static_cast<DWORD>(response.size()), &returned, nullptr)) {
		std::cerr << "Failed to execute script: " << GetLastError() << std::endl;
		return;
	}

	if (returned < responseHeaderSize) {
		std::cerr << "Driver returned an incomplete script response." << std::endl;
		return;
	}

	const auto* result = reinterpret_cast<const IoctlScriptResponse*>(response.data());
	if (result->Version != SCRIPT_ABI_VERSION || result->Outcome > SCRIPT_OUTCOME_EXCEPTION ||
		result->TextLength > SCRIPT_MAX_RESULT_SIZE ||
		result->TextLength > returned - responseHeaderSize) {
		std::cerr << "Driver returned an invalid script response." << std::endl;
		return;
	}

	const std::string text(result->Text, result->TextLength);
	if (result->Outcome == SCRIPT_OUTCOME_VALUE)
		std::cout << text << std::endl;
	else
		std::cerr << "JavaScript exception: " << text << std::endl;
}
