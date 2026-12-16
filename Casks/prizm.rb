cask "prizm" do
  version "1.0.0"
  sha256 "059d79a2093a6778b0ef161b436df9f4819cd0520c705efa3afe515d873fce39"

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
