package com.lisovskyi.security.autoconfigure.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.DefaultCsrfToken;

import static org.assertj.core.api.Assertions.assertThat;

class SpaCsrfTokenRequestHandlerTest {

    private static final String RAW = "raw-token-value";

    private final SpaCsrfTokenRequestHandler handler = new SpaCsrfTokenRequestHandler();
    private final CsrfToken token = new DefaultCsrfToken("X-XSRF-TOKEN", "_csrf", RAW);
    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @Test
    void theHeaderValueIsUsedAsIsBecauseTheSpaReadsTheRawCookie() {
        request.addHeader("X-XSRF-TOKEN", RAW);

        assertThat(handler.resolveCsrfTokenValue(request, token)).isEqualTo(RAW);
    }

    @Test
    void noTokenMeansNothingToResolve() {
        request.addHeader("X-XSRF-TOKEN", RAW);

        assertThat(handler.resolveCsrfTokenValue(request, null)).isNull();
    }

    @Test
    void handleExposesTheTokenToTheViewLayerWithAMaskedValue() {
        handler.handle(request, response, () -> token);

        CsrfToken exposed = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        assertThat(exposed).isNotNull();
        // BREACH protection: every response carries a differently masked copy of the token
        assertThat(exposed.getToken()).isNotEqualTo(RAW);
        assertThat(request.getAttribute("_csrf")).isNotNull();
    }

    @Test
    void withoutAHeaderTheMaskedRequestParameterIsDecodedBackToTheRawToken() {
        handler.handle(request, response, () -> token);
        String masked = ((CsrfToken) request.getAttribute(CsrfToken.class.getName())).getToken();

        MockHttpServletRequest formPost = new MockHttpServletRequest();
        formPost.setParameter("_csrf", masked);

        assertThat(handler.resolveCsrfTokenValue(formPost, token)).isEqualTo(RAW);
    }

    @Test
    void aBlankHeaderFailsClosedInsteadOfFallingBackToTheParameter() {
        handler.handle(request, response, () -> token);
        String masked = ((CsrfToken) request.getAttribute(CsrfToken.class.getName())).getToken();

        MockHttpServletRequest formPost = new MockHttpServletRequest();
        formPost.addHeader("X-XSRF-TOKEN", "   ");
        formPost.setParameter("_csrf", masked);

        // The default handler reads the same header, so a present-but-blank header is a failed
        // token, not a missing one: the request is rejected rather than silently re-tried.
        assertThat(handler.resolveCsrfTokenValue(formPost, token)).isNull();
    }

    @Test
    void withNeitherHeaderNorParameterNothingIsResolved() {
        assertThat(handler.resolveCsrfTokenValue(request, token)).isNull();
    }
}
