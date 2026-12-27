class AgentCatalog < Formula
  desc "Offline, persistent registry for agents, MCP servers and skills"
  homepage "https://github.com/Amirhosseing/agent-catalog"
  version "0.3.0"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-catalog/releases/download/v0.3.0/agent-catalog_0.3.0_darwin_arm64.tar.gz"
      sha256 "029439ec0f3430a947f6a0b3924ac4996f5394720949a30a2fa9c0cb27bc5260"
    else
      url "https://github.com/Amirhosseing/agent-catalog/releases/download/v0.3.0/agent-catalog_0.3.0_darwin_amd64.tar.gz"
      sha256 "a0f14f84a4be376e874cd82aeb998b30183372c2fc330a167103252cacb9d4f2"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-catalog/releases/download/v0.3.0/agent-catalog_0.3.0_linux_arm64.tar.gz"
      sha256 "4f0a00a5ffe8ac38736fdcad83fc851f86884d2959da7a477388866a106b377d"
    else
      url "https://github.com/Amirhosseing/agent-catalog/releases/download/v0.3.0/agent-catalog_0.3.0_linux_amd64.tar.gz"
      sha256 "8ed5efb7d609292374eafd795d2cfb89434f87b359c4665d8a34f0436fe62d03"
    end
  end

  def install
    bin.install Dir["*/agent-catalog"].first => "agent-catalog"
  end

  test do
    assert_match "agent-catalog 0.3.0", shell_output("#{bin}/agent-catalog version")
  end
end
