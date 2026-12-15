// Bounded reference analyzer for authorized flow summaries. No packet capture.
#include <iostream>
#include <string>

int main() {
    std::string input;
    std::getline(std::cin, input);
    if (input.size() > 2'000'000 || input.empty()) {
        std::cout << R"({"error":"bounded_input_required"})" << std::endl;
        return 1;
    }
    const bool adminPort = input.find("3389") != std::string::npos || input.find("445") != std::string::npos || input.find("22") != std::string::npos;
    std::cout << R"({"ok":true,"authorized_flow_input":true,"admin_port_signal":)" << (adminPort ? "true" : "false") << "}" << std::endl;
    return 0;
}
