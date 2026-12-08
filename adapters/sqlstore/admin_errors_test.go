package sqlstore

// adminErrorMessages is the admin plugin's code-to-message table, as another
// runtime exports it. The admin tests check every refusal they expect
// against it. FAILED_TO_CREATE_USER, raised only when the store returns no
// row, and USER_ALREADY_EXISTS, declared but never raised, cannot be reached.
var adminErrorMessages = map[string]string{
	"USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL":         "User already exists. Use another email.",
	"YOU_CANNOT_BAN_YOURSELF":                       "You cannot ban yourself",
	"YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE":      "You are not allowed to change users role",
	"YOU_ARE_NOT_ALLOWED_TO_CREATE_USERS":           "You are not allowed to create users",
	"YOU_ARE_NOT_ALLOWED_TO_LIST_USERS":             "You are not allowed to list users",
	"YOU_ARE_NOT_ALLOWED_TO_LIST_USERS_SESSIONS":    "You are not allowed to list users sessions",
	"YOU_ARE_NOT_ALLOWED_TO_BAN_USERS":              "You are not allowed to ban users",
	"YOU_ARE_NOT_ALLOWED_TO_IMPERSONATE_USERS":      "You are not allowed to impersonate users",
	"YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS":  "You are not allowed to revoke users sessions",
	"YOU_ARE_NOT_ALLOWED_TO_DELETE_USERS":           "You are not allowed to delete users",
	"YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PASSWORD":     "You are not allowed to set users password",
	"YOU_ARE_NOT_ALLOWED_TO_GET_USER":               "You are not allowed to get user",
	"NO_DATA_TO_UPDATE":                             "No data to update",
	"YOU_ARE_NOT_ALLOWED_TO_UPDATE_USERS":           "You are not allowed to update users",
	"YOU_CANNOT_REMOVE_YOURSELF":                    "You cannot remove yourself",
	"YOU_ARE_NOT_ALLOWED_TO_SET_NON_EXISTENT_VALUE": "You are not allowed to set a non-existent role value",
	"YOU_CANNOT_IMPERSONATE_ADMINS":                 "You cannot impersonate admins",
	"INVALID_ROLE_TYPE":                             "Invalid role type",
	"YOU_ARE_NOT_ALLOWED_TO_SET_USERS_EMAIL":        "You are not allowed to update users email",
	"YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PHONE_NUMBER": "You are not allowed to update users phone number",
	"PASSWORD_CANNOT_BE_UPDATED_VIA_UPDATE_USER":    "Password cannot be updated through update-user. Use the set-user-password endpoint instead",
	"USER_ID_CANNOT_BE_UPDATED":                     "User id cannot be updated",
}
