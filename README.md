# Shibboleth Survey Auth - REDCap External Module

## What does it do?

Forces survey respondents to sign in through your institution's SSO before viewing or submitting surveys on a REDCap project. It works with any login method that populates a PHP-accessible `$_SERVER` variable (such as `HTTP_REMOTE_USER` from Shibboleth or LDAP).

On REDCap servers where `/surveys/*` and `/api/*` bypass SSO so public participants can reach them, this module redirects unauthenticated survey traffic through an SSO-protected module login endpoint and back to the survey. Projects can also tie survey records to a username field to lock surveys to the matching SSO user and route users from the project's Public Survey URL straight to their own survey.

## Installing

You can install the module from the REDCap EM repo or drop it directly into your modules folder (i.e. `redcap/modules/shibboleth_survey_auth_v1.0.0`) and enable it in the Control Center and your project.

## Configuration

* **System Settings** - Set the `$_SERVER` variable containing the SSO username (defaults to `HTTP_REMOTE_USER`) and the login grace period in minutes (defaults to `15`).
* **Project Settings** - Optionally enable Allowlist checks, select a User ID field to enforce record ownership, choose a Target Survey Instrument to route users from the Public Survey URL, and customize the error page message.
