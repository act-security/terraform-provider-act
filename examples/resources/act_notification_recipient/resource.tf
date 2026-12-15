data "act_user" "lee" {
  email = "lee@example.com"
}

data "act_slack_channel" "platform" {
  name = "#platform"
}

resource "act_notification_recipient" "platform" {
  name     = "Platform team"
  user_ids = [data.act_user.lee.id]
  emails   = ["platform@example.com"]

  slack_channel {
    integration_id = data.act_slack_channel.platform.integration_id
    channel_id     = data.act_slack_channel.platform.id
  }
}
