# Expo

[Feature index](../README.md)

## Interfaces

- [x] Expo endpoints, types and options ([test](../../../plugins/expo/expo_test.go#L233))
  - [x] The Expo plugin mounts its authorization proxy, copies Expo-Origin into a missing Origin so the app's cookie-bearing requests pass, and hands a browser sign-in's cookies to the app's deep link with the callback URL kept as its prefix, under both state strategies ([test](../../../plugins/expo/expo_test.go#L233))
  - [x] A magic link to the app's scheme carries its session in the cookie query parameter and leaves the browser without one; links to HTTPS and extension pages are left alone ([test](../../../plugins/expo/expo_test.go#L379))
  - `ExpoClientStorage` — *not applicable: JavaScript only*
  - `normalizeCookieName` — *not applicable: JavaScript only*
  - `storageAdapter` — *not applicable: JavaScript only*
  - `getSetCookie` — *not applicable: JavaScript only*
  - `getCookie` — *not applicable: JavaScript only*
  - `hasAuthCookies` — *not applicable: JavaScript only*
  - `expoClient` — *not applicable: JavaScript only*
  - `setupExpoFocusManager` — *not applicable: JavaScript only*
  - [x] `ExpoOptions` ([test](../../../plugins/expo/expo_test.go#L203))
    - [x] expo.Options holds the plugin's one setting, DisableOriginOverride, and the zero value turns the Origin copy on ([test](../../../plugins/expo/expo_test.go#L203))
    - [x] `disableOriginOverride` ([test](../../../plugins/expo/expo_test.go#L203))
      - [x] A request without Origin takes Expo-Origin, which must be trusted; an explicit Origin is kept, repeated Expo-Origin values fail, and DisableOriginOverride turns the copy off ([test](../../../plugins/expo/expo_test.go#L203))
  - [x] `expo` ([test](../../../plugins/expo/expo_test.go#L233))
    - [x] expo.New returns the server plugin a native app signs in through, with social sign-in returning the session to the app's deep link ([test](../../../plugins/expo/expo_test.go#L233))
  - `setupExpoOnlineManager` — *not applicable: JavaScript only*
  - `LastLoginMethodClientConfig` — *not applicable: JavaScript only*
    - `storage`
    - `storagePrefix`
    - `customResolveMethod`
  - `lastLoginMethodClient` — *not applicable: JavaScript only*
  - [x] `GET /expo-authorization-proxy` ([test](../../../plugins/expo/expo_test.go#L233))
    - [x] The proxy plants a pending, session-free app sign-in's state cookie and redirects to the provider's authorization endpoint ([test](../../../plugins/expo/expo_test.go#L233))
    - [x] The proxy refuses, with no cookie set, URLs off a configured provider's authorization endpoint, without a state or with a fragment, repeated parameters, and state values that name no app sign-in started without a session for the URL, a guest's included ([test](../../../plugins/expo/expo_test.go#L294))
    - [x] A planted flow finished in a signed-out browser leaves that browser without a session ([test](../../../plugins/expo/expo_test.go#L361))
    - [x] A browser that already holds a session on the auth server cannot finish an app's planted sign-in: it lands on the error page with state_mismatch and no cookie parameter ([test](../../../plugins/expo/expo_test.go#L440))
