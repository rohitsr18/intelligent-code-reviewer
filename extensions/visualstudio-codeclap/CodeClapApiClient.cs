using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CodeClap.VisualStudio
{
    public sealed class CodeClapApiClient
    {
        private readonly HttpClient _http;
        private readonly Uri _baseUri;

        public CodeClapApiClient(string baseUrl, string bearerToken)
        {
            _baseUri = new Uri(baseUrl.TrimEnd('/') + "/");
            var isLocal = _baseUri.Host == "127.0.0.1" || _baseUri.Host == "localhost";
            if (_baseUri.Scheme != Uri.UriSchemeHttps && !(_baseUri.Scheme == Uri.UriSchemeHttp && isLocal))
            {
                throw new InvalidOperationException("CodeClap requires HTTPS outside localhost.");
            }
            var handler = new HttpClientHandler { AllowAutoRedirect = false };
            _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
            if (!string.IsNullOrWhiteSpace(bearerToken))
            {
                _http.DefaultRequestHeaders.Authorization =
                    new AuthenticationHeaderValue("Bearer", bearerToken);
            }
        }

        public async Task<string> SubmitReviewAsync(string jsonPayload, CancellationToken ct = default)
        {
            using var content = new StringContent(jsonPayload, Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync(new Uri(_baseUri, "api/v1/review/submit"), content, ct);
            resp.EnsureSuccessStatusCode();
            return await resp.Content.ReadAsStringAsync();
        }
    }
}
