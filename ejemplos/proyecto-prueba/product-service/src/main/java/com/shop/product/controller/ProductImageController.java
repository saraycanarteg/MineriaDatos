package com.shop.product.controller;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/products/{sku}/images")
public class ProductImageController {

    @Value("${catalog.images-dir}")
    private String imagesDir;

    @GetMapping
    public ResponseEntity<byte[]> image(@PathVariable String sku, @RequestParam String file) throws IOException {
        Path image = Paths.get(imagesDir, sku, file);
        if (!Files.exists(image)) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok().contentType(MediaType.IMAGE_JPEG).body(Files.readAllBytes(image));
    }
}
