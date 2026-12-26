class AgentCatalog < Formula
  desc "Offline, persistent registry for agents, MCP servers and skills"
  homepage "https://github.com/Amirhosseing/agent-catalog"
  version "0.2.1"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-catalog/releases/download/v0.2.1/agent-catalog_0.2.1_darwin_arm64.tar.gz"
      sha256 "1b3112ddf2e03db2ebd29050b51abec6a2b6af6dc40db7dd4e5475e78e22824b"
    else
      url "https://github.com/Amirhosseing/agent-catalog/releases/download/v0.2.1/agent-catalog_0.2.1_darwin_amd64.tar.gz"
      sha256 "c2a4fa062b6e0a7f802a7bcde3bccbbd9545994901e51870371a3bdd52c53704"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-catalog/releases/download/v0.2.1/agent-catalog_0.2.1_linux_arm64.tar.gz"
      sha256 "336e5da98652070074c32c649cc8317c49c2a811190378daefbd49a9404d842b"
    else
      url "https://github.com/Amirhosseing/agent-catalog/releases/download/v0.2.1/agent-catalog_0.2.1_linux_amd64.tar.gz"
      sha256 "491b5eac436e61a755d2015b6aff0cd9c66ec06a3f6a52382ce807a223e05d50"
    end
  end

  def install
    bin.install Dir["*/agent-catalog"].first => "agent-catalog"
  end

  test do
    assert_match "agent-catalog 0.2.1", shell_output("#{bin}/agent-catalog version")
  end
end
