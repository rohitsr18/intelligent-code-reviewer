package com.codeclap.jetbrains

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

class CodeClapApiClient(private val baseUrl: String, private val token: String) {
    private val client: HttpClient = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    init {
        val uri = URI.create(baseUrl)
        val isLocal = uri.host == "127.0.0.1" || uri.host == "localhost"
        require(uri.scheme == "https" || (uri.scheme == "http" && isLocal)) {
            "CodeClap requires HTTPS outside localhost."
        }
    }

    fun submitReview(jsonPayload: String): String {
        val req = HttpRequest.newBuilder()
            .uri(URI.create("${baseUrl.trimEnd('/')}/api/v1/review/submit"))
            .timeout(Duration.ofSeconds(15))
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer $token")
            .POST(HttpRequest.BodyPublishers.ofString(jsonPayload))
            .build()
        val resp = client.send(req, HttpResponse.BodyHandlers.ofString())
        check(resp.statusCode() in 200..299) { "CodeClap HTTP ${resp.statusCode()}" }
        return resp.body()
    }
}
