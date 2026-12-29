import Foundation
import Virtualization

// This test fixture has no networks, graphic devices, writable host volumes or input shell.
// Its only channel is the write-only boot log of a fresh, diskless Linux VM.
@main
struct Boot {
    @MainActor static func main() async throws {
        guard CommandLine.arguments.count == 4 else {
            FileHandle.standardError.write(Data("usage: boot KERNEL INITRAMFS OUTPUT\n".utf8))
            exit(2)
        }
        let urls = CommandLine.arguments.dropFirst().map { URL(fileURLWithPath: $0) }
        let cfg = VZVirtualMachineConfiguration()
        cfg.cpuCount = 2
        cfg.memorySize = 768 * 1024 * 1024
        let loader = VZLinuxBootLoader(kernelURL: urls[0])
        loader.initialRamdiskURL = urls[1]
        loader.commandLine = "console=hvc0 rdinit=/init panic=0 loglevel=5"
        cfg.bootLoader = loader
        let port = VZVirtioConsoleDeviceSerialPortConfiguration()
        let fd = Darwin.open(urls[2].path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw CocoaError(.fileWriteFileExists) }
        let log = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        port.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: nil, fileHandleForWriting: log)
        cfg.serialPorts = [port]
        cfg.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        cfg.networkDevices = []
        cfg.directorySharingDevices = []
        cfg.socketDevices = []
        cfg.storageDevices = []
        try cfg.validate()
        let vm = VZVirtualMachine(configuration: cfg)
        try await vm.start()
        for _ in 0..<900 {
            try await Task.sleep(nanoseconds: 100_000_000)
            if vm.state == .stopped { break }
            if vm.state == .error { exit(3) }
        }
        if vm.state != .stopped {
            if vm.canStop { try await vm.stop() }
            exit(4)
        }
    }
}
