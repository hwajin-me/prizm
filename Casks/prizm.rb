cask "prizm" do
  version "1.0.1"
  sha256 "03a505dd81c6c7e4b7abd6bd4088637a1c564efc93b326496e21db5d2c156820"

  url "https://github.com/hwajin-me/prizm/releases/download/v#{version}/Prizm-#{version}.zip"
  name "Prizm"
  desc "Native client for Vaultwarden and self-hosted Bitwarden"
  homepage "https://github.com/hwajin-me/prizm"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: :tahoe

  app "Prizm.app"

  uninstall quit: "us.myong.prizm"

  zap trash: [
    "~/Library/Application Scripts/us.myong.prizm",
    "~/Library/Application Scripts/us.myong.prizm.credential-provider",
    "~/Library/Application Scripts/us.myong.prizm.safari",
    "~/Library/Containers/us.myong.prizm",
    "~/Library/Containers/us.myong.prizm.credential-provider",
    "~/Library/Containers/us.myong.prizm.safari",
    "~/Library/Group Containers/group.us.myong.prizm",
  ]
end
