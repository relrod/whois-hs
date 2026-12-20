{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Network.Whois
import Test.Hspec
import Test.Tasty (defaultMain, testGroup)
import Test.Tasty.Hedgehog (testProperty)
import Test.Tasty.Hspec (testSpec)
import WhoisTest
  ( hprop_whoisServerFor_uses_ARIN_for_IP_Addresses
  , spec_whois1With
  , spec_whoisServerFor
  )

main :: IO ()
main = do
  whoisTests <- testSpec "whois" whoisSpec
  serverForTests <- testSpec "whoisServerFor" spec_whoisServerFor
  connectorTests <- testSpec "whois1With" spec_whois1With
  defaultMain $ testGroup "tests"
    [ testGroup "spec" [whoisTests, serverForTests, connectorTests]
    , testProperty
        "whoisServerFor uses ARIN for IP addresses"
        hprop_whoisServerFor_uses_ARIN_for_IP_Addresses
    ]

whoisSpec :: Spec
whoisSpec = do
  describe "serverFor" $ do
    it "uses ARIN for IPv4 addresses" $
      serverFor "192.0.2.123"
        `shouldBe` Just (WhoisServer "whois.arin.net" 43 "n + ")
    it "uses ARIN for IPv6 addresses" $
      serverFor "2001:db8::1"
        `shouldBe` Just (WhoisServer "whois.arin.net" 43 "n + ")
    it "uses the TLD database for generic TLDs" $
      serverFor "example.com"
        `shouldBe` Just (WhoisServer "whois.verisign-grs.com" 43 "domain ")
    it "uses Punktum for .dk with its query flags" $
      serverFor "example.dk"
        `shouldBe` Just (WhoisServer "whois.punktum.dk" 43 "--show-handles ")
    it "uses denic for .de with its query flags" $
      serverFor "example.de"
        `shouldBe` Just (WhoisServer "whois.denic.de" 43 "-T dn,ace ")
    it "rejects strings without a dot" $
      serverFor "localhost" `shouldBe` Nothing

  describe "whois" $
    it "returns no results for input without a server" $ do
      result <- whois "localhost"
      result `shouldBe` (Nothing, Nothing)

  describe "whois1" $
    it "returns Nothing when the connection fails" $ do
      result <- whois1 "example.com" (WhoisServer "127.0.0.1" 1 "")
      result `shouldBe` Nothing
