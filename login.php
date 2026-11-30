<?php

namespace UWMadison\ShibbolethSurveyAuth;

// Being able to access this page means the user has logged in
// http://localhost.edu/redcap_v99.9.99/ExternalModules/?prefix=shibboleth_survey_auth&page=login&pid=16&s=1234567890

/** @var ShibbolethSurveyAuth $module */
/** @var int $project_id */
$generic_error = "Unable to authenticate user. Please contact your REDCap administrator.";
$user = $module->getAuthenticatedUser();

if (!empty($_GET["unauthorized"])) {
	$module->renderUnauthorizedPage($project_id ?? null, $user);
	exit;
}

$survey = (string) ($_GET["s"] ?? "");
if ($survey === "" || $user === "" || empty($project_id) || !preg_match('/^[A-Za-z0-9]{10,16}$/', $survey))
	die($generic_error);

// Normalize the survey code before using it in a redirect
$survey = rawurlencode($survey);

// On cross-site SAML POST redirects, browsers may withhold SameSite=Strict survey session cookies;
// trigger a single same-site refresh so the cookie is sent without risking an infinite refresh loop.
$session = $module->getSurveySessionCookie();
if (empty($session)) {
	if (empty($_GET["r"])) {
		$retryUrl = $module->getUrl("login.php", true) . "&s=$survey&r=1";
		header("Refresh: 0; url=$retryUrl");
		exit;
	}
	die($generic_error);
}

// Check if user is on the allowlist
if (!$module->isUserAllowed($project_id, $user)) {
	$module->renderUnauthorizedPage($project_id, $user);
	exit;
}

// Build hash and redirect to survey
$time = time();
$hash = $module->makeHash($project_id, $session, $user, $time);
$base = rtrim(APP_PATH_WEBROOT_FULL, "/") . "/";
$isHttps = (!empty($_SERVER["HTTPS"]) && strtolower((string) $_SERVER["HTTPS"]) !== "off")
	|| strtolower((string) ($_SERVER["HTTP_X_FORWARDED_PROTO"] ?? "")) === "https"
	|| str_starts_with(strtolower($base), "https://");

// Set cookie and redirect
setcookie("ShibbolethSurveyAuth", $hash, [
	"expires" => 0,
	"path" => "/",
	"secure" => $isHttps,
	"httponly" => true,
	"samesite" => "Lax",
]);
header("Location: {$base}surveys/?s={$survey}");
exit;
