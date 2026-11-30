$ErrorActionPreference = "Stop"
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null

# Make any text safe to put inside XML (& < > " ').
function X([string]$s) { [Security.SecurityElement]::Escape($s) }

$duration = if ($env:VIGILON_DURATION -eq "long") { "long" } else { "short" }

# Round owl instead of the small app icon, plus the Vigilon banner on top.
$images = ""
if ($env:VIGILON_LOGO) { $images += "<image placement=`"appLogoOverride`" hint-crop=`"circle`" src=`"$(X $env:VIGILON_LOGO)`"/>" }
if ($env:VIGILON_HERO) { $images += "<image placement=`"hero`" src=`"$(X $env:VIGILON_HERO)`"/>" }

# Clicking the toast, or its "Open ..." button, opens the dashboard in the browser.
$launch = ""
$actions = "<actions>"
if ($env:VIGILON_OPEN_URL) {
    $url = X $env:VIGILON_OPEN_URL
    $launch = " activationType=`"protocol`" launch=`"$url`""
    $actions += "<action content=`"$(X $env:VIGILON_OPEN_LABEL)`" activationType=`"protocol`" arguments=`"$url`"/>"
}
# content="" + arguments="dismiss" = Windows' own "Dismiss" button, in the user's language.
$actions += "<action content=`"`" activationType=`"system`" arguments=`"dismiss`"/></actions>"

$toastXml = "<toast duration=`"$duration`"$launch><visual><binding template=`"ToastGeneric`">" +
    "<text>$(X $env:VIGILON_TITLE)</text><text>$(X $env:VIGILON_BODY)</text>$images" +
    "</binding></visual>$actions</toast>"

$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($toastXml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:VIGILON_APP_ID).Show(
    [Windows.UI.Notifications.ToastNotification]::new($xml))