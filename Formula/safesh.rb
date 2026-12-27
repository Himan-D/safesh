class Safesh < Formula
  desc "Zero-trust OS sandbox, domain-allowlist proxy, MCP firewall, and SHA-256 audit log for AI agents"
  homepage "https://github.com/Himan-D/safesh"
  url "https://github.com/Himan-D/safesh/archive/refs/tags/v1.0.0.tar.gz"
  license "MIT"
  head "https://github.com/Himan-D/safesh.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    assert_match "safesh", shell_output("#{bin}/safesh --version")
  end
end
