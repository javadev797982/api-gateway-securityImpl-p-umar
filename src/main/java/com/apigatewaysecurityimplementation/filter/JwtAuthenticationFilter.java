package com.apigatewaysecurityimplementation.filter;

import com.auth0.jwt.JWT;

import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;

import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
//url with the token will come to this class bcz of Global Filter(interface)- it has filter()
@Component
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {

    private static final String SECRET_KEY = "my-super-secret-key";//this secret key should match with Auth service of JwtService
//keeping this url to be open
    private static final List<String> openApiEndpoints = List.of(
            "/auth/api/v1/auth/login",
            "/auth/api/v1/auth/register",
            "/property/api/v1/property/search-property"
            
    );
//keeping this url to be protected//till auth is api gateway url// later microservice url-/api/v1/welcome/message
    private static final Map<String, List<String>> protectedEndpointsWithRoles = Map.of(
    	    //"/auth/api/v1/welcome/message", List.of("ROLE_ADMIN"),
    	    "/micro/message",List.of("Role_ADMIN")
    	);

//automatically the url with the token will come to this method-filter()
    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
    	//getting the path of url stores in requestPath
        String requestPath = exchange.getRequest().getURI().getPath();

        // Allow public endpoints//giving urlpath to isPublicEndPoint()
        if (isPublicEndpoint(requestPath)) {
            return chain.filter(exchange);//directly Bypass verifying that url
        }
//here we have exchange object//get the token along with "bearer "
        String authHeader = exchange.getRequest().getHeaders().getFirst("Authorization");
        
        //startswith("Bearer ")- if not start with "Bearer "
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);//if null unAuthorize and not starts with bearer then unauthorize
            return exchange.getResponse().setComplete();
        }
        //if above cndition is not true then extract token
//substring()-help in skip character
        String token = authHeader.substring(7);

        try {
        	//decode token will get here
            DecodedJWT jwt = JWT.require(Algorithm.HMAC256(SECRET_KEY))
                    .build()
                    .verify(token);
//getting role of this token
            String role = jwt.getClaim("role").asString();

            System.out.println("Request path: " + requestPath);
            System.out.println("Role from token: " + role);

            if (!isAuthorized(requestPath, role)) {
                exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                return exchange.getResponse().setComplete();
            }

            // Pass role to downstream services (optional)
            //authorization here
            exchange = exchange.mutate()
                    .request(r -> r.header("X-User-Role", role))
                    .build();

        } catch (JWTVerificationException e) {
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }

        return chain.filter(exchange);
    }
//url path giving to this method
    private boolean isPublicEndpoint(String path) {
        return openApiEndpoints.stream().anyMatch(path::equalsIgnoreCase);//it will check wheateher this url present inside this arraylist(openApiEndPoint)
    }
//this method taking path and role
    private boolean isAuthorized(String path, String role) {
    	//checking happening
        for (Map.Entry<String, List<String>> entry : protectedEndpointsWithRoles.entrySet()) {
            String protectedPath = entry.getKey();
            List<String> allowedRoles = entry.getValue();

            if (path.startsWith(protectedPath)) {
                System.out.println("Matched protected path: " + protectedPath + " | Allowed roles: " + allowedRoles);
                return allowedRoles.contains(role);
            }
        }
        return true; // Allow access if path is not protected (can be changed to false to deny by default)
    }

    @Override
    public int getOrder() {
        return -1;
    }
}
