cask "prizm" do
  version "1.0.6"
  sha256 "e09b6e9bea162eea9e4070e8b9e918919f17189a846a6cc31f12b19bcbc7c17b"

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
