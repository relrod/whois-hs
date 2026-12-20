{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.Either (isLeft)
import Network.Whois
import Test.Hspec
import Test.Tasty (defaultMain, testGroup)
import Test.Tasty.Hedgehog (testProperty)
import Test.Tasty.Hspec (testSpec)
import WhoisTest
  ( hprop_whoisServerFor_uses_ARIN_for_IP_Addresses
  , spec_queryServerWith
  , spec_whoisServerFor
  )

main :: IO ()
main = do
  whoisTests <- testSpec "whois" whoisSpec
  serverForTests <- testSpec "whoisServerFor" spec_whoisServerFor
  queryTests <- testSpec "queryServerWith" spec_queryServerWith
  defaultMain $ testGroup "tests"
    [ testGroup "spec" [whoisTests, serverForTests, queryTests]
    , testProperty
        "whoisServerFor uses ARIN for IP addresses"
        hprop_whoisServerFor_uses_ARIN_for_IP_Addresses
    ]

whoisSpec :: Spec
whoisSpec = do
  describe "whoisServerFor" $ do
    it "uses ARIN for IPv4 addresses" $
      whoisServerFor "192.0.2.123"
        `shouldBe` Right (WhoisServer "whois.arin.net" 43 "n + ")
    it "uses ARIN for IPv6 addresses" $
      whoisServerFor "2001:db8::1"
        `shouldBe` Right (WhoisServer "whois.arin.net" 43 "n + ")
    it "uses the TLD database for generic TLDs" $
      whoisServerFor "example.com"
        `shouldBe` Right (WhoisServer "whois.verisign-grs.com" 43 "domain ")
    it "uses Punktum for .dk with its query flags" $
      whoisServerFor "example.dk"
        `shouldBe` Right (WhoisServer "whois.punktum.dk" 43 "--show-handles ")
    it "uses denic for .de with its query flags" $
      whoisServerFor "example.de"
        `shouldBe` Right (WhoisServer "whois.denic.de" 43 "-T dn,ace ")

  describe "whois" $
    it "returns InvalidAddress for malformed IP addresses" $ do
      result <- whois "256.0.0.0"
      result `shouldBe` Left InvalidAddress

  describe "queryServer" $
    it "returns NetworkError when the connection fails" $ do
      result <- queryServer (WhoisServer "127.0.0.1" 1 "") "example.com"
      result `shouldSatisfy` isLeft
