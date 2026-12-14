param([string]$BaseUrl = 'http://127.0.0.1:8080')
$ErrorActionPreference = 'Stop'
$settings = @{}
Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\.env') | ForEach-Object {
    if ($_ -match '^([^#=]+)=(.*)$') { $settings[$matches[1]] = $matches[2] }
}
$handler = [System.Net.Http.HttpClientHandler]::new()
$handler.AllowAutoRedirect = $false
$client = [System.Net.Http.HttpClient]::new($handler)
$client.DefaultRequestHeaders.Add('X-Requested-With', 'sub-proxy-dashboard')
function Assert-Result($condition, [string]$message) {
    if (-not $condition) { throw $message }
    Write-Output "PASS: $message"
}
function Send-Login([string]$password) {
    $body = @{ username = $settings['ADMIN_USER']; password = $password } | ConvertTo-Json -Compress
    $content = [System.Net.Http.StringContent]::new($body, [Text.Encoding]::UTF8, 'application/json')
    try { return $client.PostAsync("$BaseUrl/api/login", $content).GetAwaiter().GetResult() }
    finally { $content.Dispose() }
}
try {
    $response = $client.GetAsync("$BaseUrl/").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 303 -and $response.Headers.Location.OriginalString -eq '/login') 'Anonymous dashboard redirects to login'
    Assert-Result (-not $response.Headers.Contains('WWW-Authenticate')) 'No Basic Auth challenge'
    $response = $client.GetAsync("$BaseUrl/shadowrocket-qr?origin=$([uri]::EscapeDataString($BaseUrl))").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 303 -and $response.Headers.Location.OriginalString -eq '/login') 'Anonymous subscription QR request requires login'
    $response = $client.GetAsync("$BaseUrl/login").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 200 -and $response.Content.ReadAsStringAsync().Result.Contains('id="login-form"')) 'Login page is available'
    $response = $client.GetAsync("$BaseUrl/api/nodes").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 401) 'Anonymous API request is rejected'
    $response = Send-Login 'incorrect-smoke-test-password'
    Assert-Result ($response.StatusCode -eq 401) 'Incorrect password is rejected'
    $response = Send-Login $settings['ADMIN_PASSWORD']
    Assert-Result ($response.StatusCode -eq 200) 'Correct credentials sign in'
    $cookie = @($response.Headers.GetValues('Set-Cookie'))[0]
    Assert-Result ($cookie.Contains('HttpOnly') -and $cookie.Contains('SameSite=Strict')) 'Session cookie has protection flags'
    $response = $client.GetAsync("$BaseUrl/").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 200 -and $response.Content.ReadAsStringAsync().Result.Contains('id="node-dialog"')) 'Session can access dashboard'
    $response = $client.GetAsync("$BaseUrl/shadowrocket-qr?origin=$([uri]::EscapeDataString($BaseUrl))").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 200 -and $response.Content.Headers.ContentType.MediaType -eq 'image/svg+xml' -and $response.Content.ReadAsStringAsync().Result.Contains('<svg')) 'Session can generate subscription QR'
    Assert-Result ($response.Headers.CacheControl.NoStore) 'Subscription QR is not cached'
    $response = $client.GetAsync("$BaseUrl/shadowrocket-qr?origin=invalid").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 400) 'Invalid subscription QR origin is rejected'
    $response = $client.GetAsync("$BaseUrl/api/nodes").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 200) 'Session can access management API'
    $client.DefaultRequestHeaders.Remove('X-Requested-With') | Out-Null
    $response = $client.PostAsync("$BaseUrl/api/logout", [System.Net.Http.StringContent]::new('')).GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 403) 'Write without CSRF header is rejected'
    $client.DefaultRequestHeaders.Add('X-Requested-With', 'sub-proxy-dashboard')
    $response = $client.PostAsync("$BaseUrl/api/logout", [System.Net.Http.StringContent]::new('')).GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 204) 'Sign out succeeds'
    $handler.CookieContainer.SetCookies([uri]$BaseUrl, ($cookie -split ';', 2)[0])
    $response = $client.GetAsync("$BaseUrl/api/nodes").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 401) 'Revoked session cannot be reused'
    $response = $client.GetAsync("$BaseUrl/sub/$($settings['SUB_TOKEN'])?format=singbox").GetAwaiter().GetResult()
    Assert-Result ($response.StatusCode -eq 200) 'Token subscription works without admin login'
} finally { $client.Dispose(); $handler.Dispose() }
