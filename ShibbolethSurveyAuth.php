<?php

namespace UWMadison\ShibbolethSurveyAuth;

use ExternalModules\AbstractExternalModule;
use REDCap;

class ShibbolethSurveyAuth extends AbstractExternalModule
{
	private $defaultGrace = 15;
	private $defaultItem = "HTTP_REMOTE_USER";

	public function redcap_module_system_enable($version)
	{
		$salt = $this->getSystemSetting("salt");
		$pepper = $this->getSystemSetting("pepper");
		$userItem = $this->getSystemSetting("user-item");
		$grace = $this->getSystemSetting("grace");
		if (empty($salt))
			$this->setSystemSetting("salt", base64_encode(random_bytes(32)));
		if (empty($pepper))
			$this->setSystemSetting("pepper", base64_encode(random_bytes(32)));
		if (empty($userItem))
			$this->setSystemSetting("user-item", $this->defaultItem);
		if (empty($grace))
			$this->setSystemSetting("grace", $this->defaultGrace);
	}

	public function validateSettings($settings): ?string
	{
		if (empty($this->getProjectId())) {
			$grace = $settings["grace"] ?? "";
			if ($grace !== "" && (!ctype_digit((string) $grace) || intval($grace) < 1))
				return "Grace Time must be a whole number of at least 1 minute.";
			return null;
		}

		$enforceMatch = !empty($settings["enforce-user-match"]);
		$targetInstrument = (string) ($settings["router-target-instrument"] ?? "");
		$userField = (string) ($settings["user-field"] ?? "");

		if (($enforceMatch || $targetInstrument !== "") && $userField === "")
			return "Please select a User ID Field when enabling Enforce Record User Match or setting a Target Survey Instrument.";

		return null;
	}

	public function redcap_survey_page_top($project_id, $record, $instrument, $event, $group, $survey)
	{
		$auth = (string) ($_COOKIE["ShibbolethSurveyAuth"] ?? "");
		$session = $this->getSurveySessionCookie();
		$user = $this->getAuthenticatedUser();
		$time = time();

		// If unauthenticated, kick to login
		if ($auth === "" || $user === "" || empty($session)) {
			$this->sendToAuthPage($survey);
			return;
		}

		// Calc valid hashes and verify cookie in constant time
		$grace = intval($this->getSystemSetting("grace"));
		$grace = $grace <= 0 ? $this->defaultGrace : $grace;
		$hashValid = false;
		for ($i = 0; $i <= $grace; $i++) {
			if (hash_equals($this->makeHash($project_id, $session, $user, $time - (60 * $i)), $auth)) {
				$hashValid = true;
				break;
			}
		}

		if (!$hashValid) {
			$this->sendToAuthPage($survey);
			return;
		}

		// Enforce allowlist immediately even if user already holds a session cookie
		if (!$this->isUserAllowed($project_id, $user)) {
			$this->sendToUnauthorizedPage();
			return;
		}

		// Route user if visiting the Public Survey URL ($record is empty) and a Target Survey is configured
		$targetInstrument = (string) $this->getProjectSetting("router-target-instrument", $project_id);
		if (empty($record) && $targetInstrument !== "") {
			$this->redirectUserOrFail($project_id, $user, "Survey Redirect");
			return;
		}

		// Enforce record ownership if enabled and viewing an existing record (fail closed if user-field is unset)
		$enforceMatch = $this->getProjectSetting("enforce-user-match", $project_id) == "1";
		$userField = (string) $this->getProjectSetting("user-field", $project_id);
		if ($enforceMatch && !empty($record)) {
			if ($userField === "" || !$this->doesRecordMatchUser($project_id, (string) $record, $userField, $user)) {
				REDCap::logEvent("Unauthorized Survey Access", "Blocked user: $user", null, $record, $event, $project_id);
				$this->redirectUserOrFail($project_id, $user, "Unauthorized Survey Redirect");
				return;
			}
		}

		// Log a successful authentication
		REDCap::logEvent("Authenticated Survey", "User: $user", null, $record, $event, $project_id);

		// User is authenticated, check for action tag and build JS
		$js = [];
		$encodedUser = json_encode($user);
		$dd = REDCap::getDataDictionary($project_id, "array", false, null, $instrument);
		foreach ($dd as $field => $props) {
			if (in_array($props["field_type"], ["text", "notes"]) && preg_match('/@SSOUSER\b/', $props["field_annotation"] ?? "")) {
				$tag = $props["field_type"] == "notes" ? "textarea" : "input";
				$selector = json_encode("{$tag}[name={$field}]");
				$js[] = "{ const el = document.querySelector($selector); if (el) { el.value = $encodedUser; el.dispatchEvent(new Event('change')); } }";
			}
		}

		// If action tag exists, pass down JS to fill in the field
		if (count($js) > 0) {
			$js = implode("\n\t\t\t\t", $js);
			echo "<script>document.addEventListener('DOMContentLoaded', () => {\n\t\t\t\t$js\n\t\t\t});</script>";
		}
	}

	public function getAuthenticatedUser(): string
	{
		$item = $this->getSystemSetting("user-item");
		$key = empty($item) ? $this->defaultItem : $item;
		return trim((string) ($_SERVER[$key] ?? ""));
	}

	public function getSurveySessionCookie(): ?string
	{
		$session = null;
		foreach ($_COOKIE as $key => $value) {
			if (str_starts_with($key, "redcap_survey_session_"))
				$session = $value;
		}
		return $session;
	}

	public function isUserAllowed($project_id, string $user): bool
	{
		if ($this->getProjectSetting("allowlist", $project_id) != "1")
			return true;

		$q = $this->query("SELECT 1 FROM redcap_user_allowlist WHERE LOWER(username) = LOWER(?)", [$user]);
		return $q->num_rows > 0;
	}

	public function makeHash($project_id, $session, $user, $time): string
	{
		$salt = $this->getSystemSetting("salt");
		$pepper = $this->getSystemSetting("pepper");
		$time = round($time / 60) * 60; // rounded to nearest min
		return hash("sha256", "$salt$project_id$session$user$time$pepper");
	}

	public function resolveUserSurveyLink($project_id, string $user, string $logAction): ?string
	{
		$userField = (string) $this->getProjectSetting("user-field", $project_id);
		$targetInstrument = (string) $this->getProjectSetting("router-target-instrument", $project_id);
		if ($userField === "" || $targetInstrument === "")
			return null;

		$recordId = $this->findRecordForUser($project_id, $userField, $user);
		if ($recordId === null)
			return null;

		$firstEventId = $this->getFirstEventId($project_id);
		$surveyLink = REDCap::getSurveyLink($recordId, $targetInstrument, $firstEventId);
		if (empty($surveyLink))
			return null;

		REDCap::logEvent($logAction, "Redirecting $user", null, $recordId, $firstEventId, $project_id);
		return $surveyLink;
	}

	public function doesRecordMatchUser($project_id, string $record, string $userField, string $user): bool
	{
		$normalizedUser = strtolower(trim($user));
		if ($normalizedUser === "")
			return false;

		if ($userField === $this->getRecordIdField($project_id))
			return strtolower(trim($record)) === $normalizedUser;

		$firstEventId = $this->getFirstEventId($project_id);
		$data = REDCap::getData($project_id, "array", $record, [$userField], $firstEventId);
		$rawVal = $data[$record][$firstEventId][$userField] ?? "";
		if (is_array($rawVal))
			return false;

		$setUser = strtolower(trim((string) $rawVal));
		return $setUser !== "" && $setUser === $normalizedUser;
	}

	public function findRecordForUser($project_id, string $userField, string $user): ?string
	{
		$normalizedUser = strtolower(trim($user));
		if ($normalizedUser === "")
			return null;

		$pk = $this->getRecordIdField($project_id);
		$firstEventId = $this->getFirstEventId($project_id);
		$fields = array_values(array_unique([$pk, $userField]));
		$data = REDCap::getData($project_id, "array", null, $fields, $firstEventId);

		foreach ($data as $recordId => $events) {
			$rawVal = $userField === $pk
				? $recordId
				: ($events[$firstEventId][$userField] ?? "");
			if (is_array($rawVal))
				continue;

			$val = strtolower(trim((string) $rawVal));
			if ($val !== "" && $val === $normalizedUser)
				return (string) $recordId;
		}

		return null;
	}

	public function renderUnauthorizedPage($project_id, string $user = ""): void
	{
		http_response_code(403);
		$customHtml = !empty($project_id) ? (string) $this->getProjectSetting("error-page-text", $project_id) : "";

		if (trim(strip_tags($customHtml)) === "") {
			$body = "<h2>Access Restricted</h2>"
				. "<p>You do not have permission to access this survey, or no survey record was found for your account.</p>"
				. "<p>If you believe this is an error, please contact the study administrator.</p>";
		} else {
			$safeUser = htmlspecialchars($user, ENT_QUOTES, "UTF-8");
			$body = REDCap::filterHtml($customHtml);
			$body = str_ireplace("[username]", $safeUser, $body);
		}

		echo "<!DOCTYPE html>
<html lang=\"en\">
<head>
	<meta charset=\"utf-8\">
	<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
	<title>Survey Access</title>
	<style>
		body {
			margin: 0;
			padding: 24px;
			font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
			background: #f4f6f8;
			color: #1f2937;
			display: flex;
			align-items: center;
			justify-content: center;
			min-height: calc(100vh - 48px);
		}
		.card {
			background: #ffffff;
			max-width: 560px;
			width: 100%;
			padding: 32px;
			border-radius: 8px;
			border-top: 4px solid #b91c1c;
			box-shadow: 0 2px 10px rgba(0, 0, 0, 0.08);
			line-height: 1.6;
		}
		.card h1, .card h2, .card h3 {
			margin-top: 0;
			color: #111827;
		}
		.card p:last-child {
			margin-bottom: 0;
		}
	</style>
</head>
<body>
	<main class=\"card\">$body</main>
</body>
</html>";
	}

	private function redirectUserOrFail($project_id, string $user, string $logAction): void
	{
		$surveyLink = $this->resolveUserSurveyLink($project_id, $user, $logAction);
		if (!empty($surveyLink)) {
			header("Location: $surveyLink");
			exit;
		}

		$this->sendToUnauthorizedPage();
	}

	private function sendToUnauthorizedPage(): void
	{
		$unauthUrl = $this->getUrl("login.php", true) . "&unauthorized=1";
		header("Location: $unauthUrl");
		exit;
	}

	private function sendToAuthPage($survey): void
	{
		$url = $this->getUrl("login.php", true);
		$safeSurvey = rawurlencode((string) $survey);
		header("Location: $url&s=$safeSurvey");
		exit;
	}
}
