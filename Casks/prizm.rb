cask "prizm" do
  version "1.0.2"
  sha256 "4486b8dcbf1c1b137b04d766a9d7033234216042a16a0a22a03f4f7fb285191d"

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
