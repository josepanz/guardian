package com.example.m2m;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/** Microservicio que expone una API protegida por guardian y consume otra con credenciales M2M. */
@SpringBootApplication
@EnableConfigurationProperties(M2mProperties.class)
public class Application {

  public static void main(String[] args) {
    SpringApplication.run(Application.class, args);
  }
}
